// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! MT76 CONNAC2 station records plus the shared IEEE management plan.
//! Firmware layouts follow Linux ecd997b0189a mt76_connac_mcu.{c,h}.
use super::firmware_transport::ScanBss;
use super::vif_slots::Link;
use alloc::{vec, vec::Vec};
use narf_wireless::association::JoinPlan as ManagementPlan;
pub use narf_wireless::association::{validate_sme_ies, Error, Phase, SecurityMode};
#[cfg(any(test, feature = "builtin"))]
use narf_wireless::rsn::{self, RsnIe, Suite};
const RATES: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];

#[path = "ap_plan.rs"]
pub(crate) mod ap;

#[path = "wmm.rs"]
pub(crate) mod wmm;

/// CONNAC2 legacy TX rate, selected from the AP's validated basic rates.
/// Linux mt76_rates: OFDM hardware indices are deliberately not linear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LegacyRate(u16);

impl LegacyRate {
    pub(crate) const ONE_MBPS: Self = Self(0);
    pub(crate) const SIX_MBPS: Self = Self(75);

    pub(super) const MT7925_TABLE_BASE: u8 = 11;
    pub(super) const HARDWARE: [u16; 12] = [0, 1, 2, 3, 75, 79, 74, 78, 73, 77, 72, 76];
    fn lowest(basic: u16) -> Self {
        // CCK precedes OFDM in the bitmap: 11Mbps has a lower bit than
        // 6Mbps. Select the lowest actual rate, not the lowest set bit.
        let index = (0..RATES.len())
            .filter(|index| basic & (1 << index) != 0)
            .min_by_key(|index| RATES[*index])
            .expect("shared plan has a nonempty validated basic-rate set");
        Self(Self::HARDWARE[index])
    }

    /// mt7925_get_rates_table indexes mt76_rates from MT792x_BASIC_RATES_TBL.
    pub(crate) fn table_index(self) -> u8 {
        Self::MT7925_TABLE_BASE
            + Self::HARDWARE
                .iter()
                .position(|&rate| rate == self.0)
                .expect("validated legacy rate") as u8
    }

    pub(crate) fn hardware(self) -> u16 {
        self.0
    }
}
/// An SAE password, held by value so `Security` stays `Copy`. Linux mt7921
/// leaves SAE to the SME; NARF's in-kernel SME bounds it at 128 octets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SaePassword {
    bytes: [u8; 128],
    len: u8,
}
impl core::fmt::Debug for SaePassword {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SaePassword { .. }")
    }
}
impl SaePassword {
    pub fn new(password: &[u8]) -> Option<Self> {
        if password.is_empty() || password.len() > 128 {
            return None;
        }
        let mut bytes = [0; 128];
        bytes[..password.len()].copy_from_slice(password);
        Some(Self {
            bytes,
            len: password.len() as u8,
        })
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Open,
    /// WPA2-PSK without management-frame protection (`ieee80211w=0`).
    Wpa2Psk {
        psk: [u8; 32],
    },
    /// WPA2-PSK/PSK-SHA256 with `ieee80211w=1` (`required = false`) or
    /// `ieee80211w=2`: MFPC (|MFPR) in the RSNE, IGTK and BIP when the AP
    /// also sets MFPC.
    Wpa2PskPmf {
        psk: [u8; 32],
        required: bool,
    },
    /// WPA2-Personal exactly as a supplicant selected it for the owner to
    /// run: AKM `akm` (PSK 2 or PSK-SHA256 6) under `ieee80211w` = `pmf`.
    /// The plan offers only that AKM, so the owner's RSNE repeats the
    /// supplicant's choice.
    Wpa2PskSelected {
        psk: [u8; 32],
        akm: u8,
        pmf: narf_wireless::association::Pmf,
    },
    /// WPA3-Personal: SAE authentication (sae_pwe=2), PMF required.
    Wpa3Sae {
        password: SaePassword,
    },
}
impl core::fmt::Debug for Security {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Open => "Open",
            Self::Wpa2Psk { .. } => "Wpa2Psk { .. }",
            Self::Wpa2PskPmf { .. } => "Wpa2PskPmf { .. }",
            Self::Wpa2PskSelected { .. } => "Wpa2PskSelected { .. }",
            Self::Wpa3Sae { .. } => "Wpa3Sae { .. }",
        })
    }
}
impl Security {
    /// Any RSN profile (WPA2 or WPA3): the association runs the 4-way
    /// handshake and installs hardware keys.
    #[inline]
    pub fn is_wpa2(&self) -> bool {
        !matches!(self, Self::Open)
    }
    /// The shared plan's security mode.
    pub fn mode(&self) -> SecurityMode {
        match self {
            Self::Open => SecurityMode::Open,
            Self::Wpa2Psk { .. } | Self::Wpa2PskPmf { .. } | Self::Wpa2PskSelected { .. } => {
                SecurityMode::Wpa2Psk
            }
            Self::Wpa3Sae { .. } => SecurityMode::Wpa3Sae {
                pwe: narf_wireless::association::SaePwe::Both,
            },
        }
    }
    /// The shared plan's key-path options. The legacy WPA2 profile keeps
    /// the default AKM set; PMF/SAE profiles add PSK-SHA256 (AKM 6), whose
    /// AES-128-CMAC EAPOL MIC the shared supplicant implements.
    pub fn options(&self) -> narf_wireless::association::JoinOptions {
        use narf_wireless::association::{AkmSet, JoinOptions, Pmf};
        match self {
            Self::Open | Self::Wpa2Psk { .. } => JoinOptions::default(),
            Self::Wpa2PskPmf { required, .. } => JoinOptions::default()
                .with_akms(AkmSet::ALL)
                .with_pmf(if *required {
                    Pmf::Required
                } else {
                    Pmf::Optional
                }),
            Self::Wpa2PskSelected { akm, pmf, .. } => JoinOptions::default()
                .with_akms(if *akm == narf_wireless::rsn::AKM_PSK_SHA256 {
                    AkmSet::PSK_SHA256
                } else {
                    AkmSet::PSK
                })
                .with_pmf(*pmf),
            Self::Wpa3Sae { .. } => JoinOptions::default().with_akms(AkmSet::ALL),
        }
    }
    /// The owner profile for a supplicant's WPA2-Personal request: its
    /// RSNE's one AKM and MFPC/MFPR bits. Without an RSNE, or for plain
    /// PSK without MFPC, the legacy profile.
    pub fn wpa2_from_supplicant(psk: [u8; 32], ie: &[u8]) -> Option<Self> {
        use narf_wireless::association::Pmf;
        use narf_wireless::rsn;
        let mut rest = ie;
        let mut found = None;
        while let [id, len, tail @ ..] = rest {
            let len = usize::from(*len);
            let body = tail.get(..len)?;
            if *id == 48 {
                if found.is_some() {
                    return None;
                }
                found = Some(rsn::RsnIe::decode_body(body)?);
            }
            rest = &tail[len..];
        }
        let Some(rsne) = found else {
            return Some(Self::Wpa2Psk { psk });
        };
        let [akm] = rsne.akms.as_slice() else {
            return None;
        };
        if akm.oui != rsn::RSN_OUI || !matches!(akm.suite_type, rsn::AKM_PSK | rsn::AKM_PSK_SHA256)
        {
            return None;
        }
        let mfpc = rsne.rsn_capabilities & rsn::RSN_CAP_MFP_CAPABLE != 0;
        let mfpr = rsne.rsn_capabilities & rsn::RSN_CAP_MFP_REQUIRED != 0;
        let pmf = match (mfpc, mfpr) {
            (false, false) => Pmf::Disabled,
            (true, false) => Pmf::Optional,
            (true, true) => Pmf::Required,
            (false, true) => return None,
        };
        Some(if akm.suite_type == rsn::AKM_PSK && pmf == Pmf::Disabled {
            Self::Wpa2Psk { psk }
        } else {
            Self::Wpa2PskSelected {
                psk,
                akm: akm.suite_type,
                pmf,
            }
        })
    }
}
/// One accepted SAE Authentication receipt.
#[derive(Debug)]
pub enum SaeOutcome {
    /// Transmit a Commit retry or our Confirm.
    Transmit(Vec<u8>),
    /// SAE accepted: transmit this (extended) association request.
    Associate(Vec<u8>),
}
/// Retains MT76 record inputs; all IEEE frame preparation/transitions are
/// delegated to the common plan, which stores no firmware/hardware state.
#[derive(Debug)]
pub struct JoinPlan {
    common: ManagementPlan,
    peer: [u8; 6],
    channel: u8,
    security: SecurityMode,
    wmm: Option<wmm::Parameters>,
    wmm_association: Vec<u8>,
    ht20: Option<super::ht20::Profile>,
    vht: Option<super::vht::Profile>,
    he: Option<super::he::Profile>,
    eht: Option<super::eht::Profile>,
    ap_phy: Option<narf_wireless::association::phy::ApElements>,
}
impl core::ops::Deref for JoinPlan {
    type Target = ManagementPlan;
    fn deref(&self) -> &Self::Target {
        &self.common
    }
}
fn unicast(address: [u8; 6]) -> bool {
    address != [0; 6] && address[0] & 1 == 0
}
// mt76_connac_mcu.h enum STA_REC_KEY_V2; mt7921 set_key uses this
// common key TLV with MCU_UNI_CMD(STA_REC_UPDATE). Tag 18 is STA_REC_MURU.
const STA_REC_KEY_V2: u16 = 17;
/// Linux v7.2 mt76_connac_mcu.h `enum mcu_cipher_type`: NONE, WEP40, WEP104,
/// WEP128, TKIP, AES_CCMP (5), CCMP_256, GCMP, GCMP_256, WAPI,
/// BIP_CMAC_128 (10). (The RXD cipher field uses the different MAC
/// `enum mt76_cipher_type`, where AES_CCMP is 4.)
pub(crate) const MCU_CIPHER_AES_CCMP: u8 = 5;
pub(crate) const MCU_CIPHER_BIP_CMAC_128: u8 = 10;

/// The cipher suites of the supplicant's RSNE in its CONNECT elements
/// (`wpa_gen_wpa_ie_rsn`: the pairwise, group and group management
/// ciphers it selected), when it names hardware data ciphers.
pub(crate) fn supplicant_ciphers(mut ies: &[u8]) -> Option<narf_wireless::rsn::Ciphers> {
    while let [id, len, rest @ ..] = ies {
        let body = rest.get(..usize::from(*len))?;
        if *id == 48 {
            let rsn = narf_wireless::rsn::RsnIe::decode_body(body)?;
            let ciphers = narf_wireless::rsn::Ciphers::of_station(&rsn)?;
            return (mcu_data_cipher(ciphers.pairwise).is_some()
                && mcu_data_cipher(ciphers.group).is_some())
            .then_some(ciphers);
        }
        ies = &rest[usize::from(*len)..];
    }
    None
}

/// `mt76_connac_mcu_get_cipher` for the data ciphers the station runs in
/// hardware (mt7921_set_key: CCMP, CCMP-256, GCMP, GCMP-256), with the
/// temporal key length.
pub(crate) fn mcu_data_cipher(suite: u8) -> Option<(u8, usize)> {
    use narf_wireless::rsn;
    let mcu = match suite {
        rsn::CIPHER_CCMP_128 => MCU_CIPHER_AES_CCMP,
        rsn::CIPHER_CCMP_256 => 6,
        rsn::CIPHER_GCMP_128 => 7,
        rsn::CIPHER_GCMP_256 => 8,
        _ => return None,
    };
    Some((mcu, rsn::data_cipher_key_len(suite)?))
}

/// The CONNAC3 cipher byte (`mt7925_mcu_get_cipher`,
/// `mt7925/mcu.c:679-698`) of an 802.11 suite: CCMP-128 →
/// AES_CCMP (4), CCMP-256 → 10, GCMP-128 → 11, GCMP-256 → 12,
/// AES-CMAC → BIP_CMAC_128 (6), TKIP → 2, WEP40 → 1, WEP104 → 5.
/// TKIP maps but is never installed: upstream swaps the MIC halves
/// (`mt7925/mcu.c:1384-1388`) and the KEY_V3 encoder copies the key
/// verbatim, so the UNI key fns below refuse it.
pub(crate) fn connac3_cipher_for_suite(suite: u8) -> Option<u8> {
    use crate::mt7925::mcu::*;
    use narf_wireless::rsn;
    Some(match suite {
        rsn::CIPHER_WEP40 => CONNAC3_CIPHER_WEP40,
        rsn::CIPHER_WEP104 => CONNAC3_CIPHER_WEP104,
        rsn::CIPHER_TKIP => CONNAC3_CIPHER_TKIP,
        rsn::CIPHER_BIP_CMAC_128 => CONNAC3_CIPHER_BIP_CMAC_128,
        rsn::CIPHER_CCMP_128 => CONNAC3_CIPHER_AES_CCMP,
        rsn::CIPHER_CCMP_256 => CONNAC3_CIPHER_CCMP_256,
        rsn::CIPHER_GCMP_128 => CONNAC3_CIPHER_GCMP,
        rsn::CIPHER_GCMP_256 => CONNAC3_CIPHER_GCMP_256,
        _ => return None,
    })
}

/// UNI pairwise key install for `link`'s peer without a plan
/// (MT7925/CONNAC3): one `STA_REC_UPDATE` with a single
/// `STA_REC_KEY_V3` (the `sta` branch of
/// `mt7925_mcu_sta_key_tlv`: `tx_key = key_type = 1`, `peer_addr`
/// = the AP address). Only the installable data ciphers
/// (CCMP/GCMP) are accepted, and TKIP is refused outright
/// (upstream swaps the MIC halves, `mt7925/mcu.c:1384-1388`,
/// which the KEY_V3 encoder does not). The rekey path calls
/// this directly (it has no `JoinPlan`, so the phase guard of
/// `JoinPlan::secure_peer_record_uni_on` cannot apply — the
/// caller is the Associated-state rekey service, which is the
/// same guarantee).
pub(crate) fn pairwise_key_record_uni_on(
    link: Link,
    key: &[u8],
    cipher: u8,
    peer_addr: [u8; 6],
) -> Result<Vec<u8>, Error> {
    use narf_wireless::rsn;
    if !matches!(
        cipher,
        rsn::CIPHER_CCMP_128 | rsn::CIPHER_CCMP_256 | rsn::CIPHER_GCMP_128 | rsn::CIPHER_GCMP_256
    ) || key.len() != rsn::data_cipher_key_len(cipher).ok_or(Error::UnsupportedSecurity)?
    {
        return Err(Error::UnsupportedSecurity);
    }
    let cipher_id = connac3_cipher_for_suite(cipher).ok_or(Error::UnsupportedSecurity)?;
    // Infallible after the guards above (the key length is already
    // validated to 16 or 32 bytes); the build can only fail on a
    // key the guards refused.
    crate::mt7925::mcu::build_uni_sta_key_req(&crate::mt7925::mcu::UniStaKeyParams {
        bss_idx: link.bss(),
        wcid_idx: u16::from(link.peer()),
        omac_idx: link.omac(),
        add: true,
        pairwise: true,
        peer_addr,
        cipher_id,
        key_id: 0,
        key,
    })
    .ok_or(Error::UnsupportedSecurity)
}

/// UNI station remove for `link`'s peer without a plan
/// (MT7925/CONNAC3): the teardown paths have no `JoinPlan`, so
/// they call this directly. Same bytes as
/// `JoinPlan::sta_remove_uni_on` — `sta_req_hdr` +
/// `STA_REC_REMOVE` + bare `STA_REC_MLD_OFF`.
pub(crate) fn sta_remove_uni_record(link: Link) -> Vec<u8> {
    crate::mt7925::mcu::build_uni_sta_remove_req(link.bss(), u16::from(link.peer()), link.omac())
}

/// UNI BSS SEC identity for a join's `Security` (MT7925/CONNAC3):
/// the vif's `CONNAC3_CIPHER_*` value plus the mode/status pair
/// `mt7925_mcu_bss_sec_tlv` (`mt7925/mcu.c:2819-2857`) derives from
/// it — OPEN (0, 1), WPA2-PSK CCMP (7, 6), WPA3-SAE GCMP (11, 8).
/// The cipher is the plan's selected suite: CCMP for WPA2-PSK,
/// GCMP for SAE (the same suites the RSNA negotiates; TKIP/WEP
/// are not offered by the plan).
pub(crate) fn uni_bss_sec_for(security: Security) -> crate::mt7925::mcu::UniBssSec {
    use crate::mt7925::mcu::*;
    match security {
        Security::Open => UniBssSec {
            mode: BSS_SEC_MODE_OPEN,
            status: 1,
            cipher: CONNAC3_CIPHER_NONE,
        },
        Security::Wpa2Psk { .. }
        | Security::Wpa2PskPmf { .. }
        | Security::Wpa2PskSelected { .. } => UniBssSec {
            mode: BSS_SEC_MODE_WPA2_PSK,
            status: 6,
            cipher: CONNAC3_CIPHER_AES_CCMP,
        },
        Security::Wpa3Sae { .. } => UniBssSec {
            mode: BSS_SEC_MODE_WPA3_SAE,
            status: 8,
            cipher: CONNAC3_CIPHER_GCMP,
        },
    }
}

/// The RXD1 `MT_RXD1_NORMAL_SEC_MODE` value (`enum mt76_cipher_type`) of
/// a frame hardware decrypted under `suite`.
pub(crate) fn mac_data_cipher(suite: u8) -> Option<u8> {
    use narf_wireless::rsn;
    Some(match suite {
        rsn::CIPHER_CCMP_128 => 4,
        rsn::CIPHER_CCMP_256 => 10,
        rsn::CIPHER_GCMP_128 => 11,
        rsn::CIPHER_GCMP_256 => 12,
        _ => return None,
    })
}

fn tlv(bytes: &mut Vec<u8>, id: u16, len: usize) -> usize {
    let offset = bytes.len();
    bytes.resize(offset + len, 0);
    bytes[offset..offset + 2].copy_from_slice(&id.to_le_bytes());
    bytes[offset + 2..offset + 4].copy_from_slice(&(len as u16).to_le_bytes());
    offset
}

/// The CONNAC3 station-update inputs [`JoinPlan::uni_sta_caps`]
/// derives from the negotiated profiles, for
/// `crate::mt7925::mcu::build_uni_sta_update_req`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UniStaCaps {
    /// `STA_REC_PHY` (`mt7925_mcu_sta_phy_tlv`).
    pub(crate) phy: crate::mt7925::mcu::UniStaPhy,
    /// HT, VHT, HW_AMSDU, HE_V2, HE_6G, EHT, each only when negotiated.
    pub(crate) cap_tlvs: Vec<u8>,
    /// `STA_REC_RA` (`mt7925_mcu_sta_rate_ctrl_tlv`).
    pub(crate) ra: crate::mt7925::mcu::UniStaRa,
    /// `sta_rec_state_v2.vht_opmode`.
    pub(crate) vht_opmode: u8,
}

/// Append one fixed-size UNI TLV built by `encode` to `out`.
fn push_uni_tlv<const N: usize>(out: &mut Vec<u8>, encode: impl FnOnce(&mut [u8]) -> Option<()>) {
    let mut tlv = [0u8; N];
    let _ = encode(&mut tlv);
    out.extend_from_slice(&tlv);
}
#[cfg(any(test, feature = "builtin"))]
fn ies(
    mut bytes: &[u8],
    mut visit: impl FnMut(u8, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    while !bytes.is_empty() {
        let head = bytes.get(..2).ok_or(Error::InvalidBss)?;
        let len = usize::from(head[1]);
        let body = bytes.get(2..2 + len).ok_or(Error::InvalidBss)?;
        visit(head[0], body)?;
        bytes = &bytes[2 + len..];
    }
    Ok(())
}
#[cfg(any(test, feature = "builtin"))]
fn management(subtype: u8, own: [u8; 6], peer: [u8; 6]) -> Vec<u8> {
    let mut frame = vec![0; 24];
    frame[0] = subtype;
    frame[4..10].copy_from_slice(&peer);
    frame[10..16].copy_from_slice(&own);
    frame[16..22].copy_from_slice(&peer);
    frame
}
impl JoinPlan {
    pub fn prepare(
        bss: &ScanBss,
        own: [u8; 6],
        ssid: &[u8],
        security: Security,
    ) -> Result<Self, Error> {
        let mode = security.mode();
        let common =
            ManagementPlan::prepare_with_options(bss, own, ssid, mode, None, security.options())?;
        let wmm = wmm::Parameters::parse(&bss.information_elements)?;
        Ok(Self {
            common,
            peer: bss.bssid,
            channel: bss.channel,
            security: mode,
            wmm,
            wmm_association: Vec::new(),
            ht20: None,
            vht: None,
            he: None,
            eht: None,
            ap_phy: None,
        })
    }
    /// Build one shared management plan on the heap. `#[inline(never)]`
    /// is load-bearing: the inlined `prepare_with_options` body (and its
    /// `Result<ManagementPlan>` temporary) would otherwise live on the
    /// caller's frame — the frame-budget gate measures `prepare_native`.
    #[inline(never)]
    fn prepare_with_options_boxed(
        bss: &ScanBss,
        own: [u8; 6],
        ssid: &[u8],
        mode: SecurityMode,
        local: Option<narf_wireless::association::phy::LocalPhy>,
        options: narf_wireless::association::JoinOptions,
    ) -> Result<alloc::boxed::Box<ManagementPlan>, super::firmware_transport::Error> {
        use super::firmware_transport::Error as NativeError;
        Ok(alloc::boxed::Box::new(
            ManagementPlan::prepare_with_options(bss, own, ssid, mode, local, options)
                .map_err(|_| NativeError::UnsupportedFirmware)?,
        ))
    }
    /// The shared management plan for a 2.4/5 GHz join: 160 MHz candidate,
    /// 80 MHz narrow fallback, then HT; HT-only and open plans when the AP
    /// offers no VHT/HT. Kept out of [`JoinPlan::prepare_native`] behind
    /// `#[inline(never)]` so the candidate/narrow plans and their
    /// `Result<ManagementPlan>` temporaries do not live on its frame
    /// (frame-budget gate: `prepare_native` is allowlisted at 9048 bytes).
    /// The plan is returned boxed: the caller holds an 8-byte box and
    /// moves the plan straight into the `JoinPlan`, with no intermediate
    /// `ManagementPlan` slot on its own frame.
    #[allow(clippy::too_many_arguments)]
    // reason: direct extraction of `prepare_native`'s body; the args are its own inputs plus the two parsed-IE inputs.
    #[inline(never)]
    fn prepare_native_common(
        bss: &ScanBss,
        own: [u8; 6],
        ssid: &[u8],
        mode: SecurityMode,
        info: super::firmware_transport::RadioInfo,
        permission: TxPermission,
        options: narf_wireless::association::JoinOptions,
        wmm_present: bool,
        ap: &narf_wireless::association::phy::ApElements,
    ) -> Result<alloc::boxed::Box<ManagementPlan>, super::firmware_transport::Error> {
        Ok(
            if bss.channel > 14
                && super::vht::qualified(info)
                && wmm_present
                && ap.vht_capability().is_some()
            {
                let candidate = Self::prepare_with_options_boxed(
                    bss,
                    own,
                    ssid,
                    mode,
                    Some(super::eht::with_eht(
                        super::he::with_he(super::vht::local(info)?, info, true, true)?,
                        info,
                        true,
                        true,
                    )?),
                    options,
                )?;
                if candidate.offered_phy().is_some_and(|offer| {
                    permission.vht_available()
                        && offer
                            .occupied_channels()
                            .iter()
                            .all(|ch| permission.channels().contains(ch))
                }) {
                    candidate
                } else {
                    let narrow = Self::prepare_with_options_boxed(
                        bss,
                        own,
                        ssid,
                        mode,
                        Some(super::eht::with_eht(
                            super::he::with_he(super::vht::local80(info)?, info, true, false)?,
                            info,
                            true,
                            false,
                        )?),
                        options,
                    )?;
                    if narrow.offered_phy().is_some_and(|offer| {
                        permission.vht_available()
                            && offer
                                .occupied_channels()
                                .iter()
                                .all(|ch| permission.channels().contains(ch))
                    }) {
                        narrow
                    } else {
                        Self::prepare_with_options_boxed(
                            bss,
                            own,
                            ssid,
                            mode,
                            Some(super::vht::ht_fallback(
                                info,
                                permission.native_width() != 0,
                            )?),
                            options,
                        )?
                    }
                }
            } else if info.capabilities.phy.ht && wmm_present && ap.ht_capability().is_some() {
                let local = super::vht::ht_fallback(info, permission.native_width() != 0)?;
                // mt7921_init_he_caps also registers 2.4GHz HE on the HT companion.
                let local = if bss.channel <= 14 {
                    super::eht::with_eht(
                        super::he::with_he(local, info, false, false)?,
                        info,
                        false,
                        false,
                    )?
                } else {
                    local
                };
                Self::prepare_with_options_boxed(bss, own, ssid, mode, Some(local), options)?
            } else {
                Self::prepare_with_options_boxed(bss, own, ssid, mode, None, options)?
            },
        )
    }
    /// `ciphers` is the supplicant's selection ([`supplicant_ciphers`]);
    /// `None` keeps CCMP-128 with BIP-CMAC-128.
    pub(crate) fn prepare_native(
        bss: &ScanBss,
        own: [u8; 6],
        ssid: &[u8],
        security: Security,
        info: super::firmware_transport::RadioInfo,
        permission: TxPermission,
        ciphers: Option<narf_wireless::rsn::Ciphers>,
    ) -> Result<Self, super::firmware_transport::Error> {
        use super::firmware_transport::Error as NativeError;
        let options = match ciphers {
            Some(ciphers) => security.options().with_ciphers(ciphers),
            None => security.options(),
        };
        if is_six_ghz(bss) || permission.six.is_some() {
            return Self::prepare_native_6ghz(bss, own, ssid, security, info, permission, options);
        }
        if permission.native_width() == super::cmd::CH_BW_160 && !super::vht::wide160(info) {
            return Err(NativeError::UnsupportedFirmware);
        }
        let mode = security.mode();
        let wmm =
            wmm::Parameters::parse(&bss.information_elements).map_err(|_| NativeError::Bounds)?;
        let ap = narf_wireless::association::phy::ApElements::parse(&bss.information_elements)
            .map_err(|_| NativeError::Bounds)?;
        let mut plan = Self {
            common: *Self::prepare_native_common(
                bss,
                own,
                ssid,
                mode,
                info,
                permission,
                options,
                wmm.is_some(),
                &ap,
            )?,
            peer: bss.bssid,
            channel: bss.channel,
            security: mode,
            wmm,
            wmm_association: Vec::new(),
            ht20: None,
            vht: None,
            he: None,
            eht: None,
            ap_phy: None,
        };
        if permission.native_width() >= super::cmd::CH_BW_80
            && plan.common.offered_phy().is_none_or(|o| o.vht().is_none())
        {
            return Err(NativeError::UnsupportedFirmware);
        }
        if let Some(offer) = plan.common.offered_phy() {
            if permission.native_width() == super::cmd::CH_BW_160
                && offer.width() != narf_wireless::association::phy::Width::OneSixty
            {
                return Err(NativeError::UnsupportedFirmware);
            }
            super::vht::check_offer(offer)?;
            plan.ht20 = Some(super::ht20::Profile::from_shared(
                offer.ht(),
                permission.native_width(),
            ));
        } else {
            plan.offer_ht20(info, bss, permission)?;
        }
        Ok(plan)
    }
    /// A 6 GHz plan (`JoinPlan::prepare_6ghz`) from the station's 6 GHz
    /// profile and the grant's regulatory rule. The grant must be the one
    /// `TxPermission::from_ap` derived for this BSS: same primary, centre,
    /// width and power type as the plan (`six_ghz::plan` is deterministic).
    /// `#[inline(never)]` keeps its inlined `prepare_6ghz` body and
    /// `SixGhzLocal` temporaries off `prepare_native`'s frame (same
    /// frame-budget gate as `prepare_native_common`).
    #[inline(never)]
    fn prepare_native_6ghz(
        bss: &ScanBss,
        own: [u8; 6],
        ssid: &[u8],
        security: Security,
        info: super::firmware_transport::RadioInfo,
        permission: TxPermission,
        options: narf_wireless::association::JoinOptions,
    ) -> Result<Self, super::firmware_transport::Error> {
        use super::firmware_transport::Error as NativeError;
        let grant = permission.six.ok_or(NativeError::Authority)?;
        if !is_six_ghz(bss) || permission.channel != bss.channel {
            return Err(NativeError::Authority);
        }
        // 6 GHz security (shared prepare_6ghz): SAE with H2E only.
        if !matches!(security, Security::Wpa3Sae { .. }) {
            return Err(NativeError::Bounds);
        }
        let local = narf_wireless::association::six_ghz::SixGhzLocal::new(
            super::he::local_he(info, true, true)?,
            super::six_ghz::capability(info)?,
            grant.rule(),
        )
        .map_err(|_| NativeError::UnsupportedFirmware)?;
        // EHT on top of HE when the firmware reports it. The grant
        // (`six_ghz::local`) negotiates the same profile, so grant and
        // join agree on the EHT width.
        let local = if super::eht::qualified(info, true) {
            local
                .with_eht(super::eht::local_eht(info, true, true)?)
                .map_err(|_| NativeError::UnsupportedFirmware)?
        } else {
            local
        };
        let wmm =
            wmm::Parameters::parse(&bss.information_elements).map_err(|_| NativeError::Bounds)?;
        let common = ManagementPlan::prepare_6ghz(bss, own, ssid, security.mode(), &local, options)
            .map_err(|error| match error {
                Error::UnsupportedSecurity => NativeError::Bounds,
                _ => NativeError::UnsupportedFirmware,
            })?;
        let plan = common.six_ghz().ok_or(NativeError::UnsupportedFirmware)?;
        if !grant.matches(plan) {
            return Err(NativeError::Authority);
        }
        Ok(Self {
            common,
            peer: bss.bssid,
            channel: bss.channel,
            security: security.mode(),
            wmm,
            wmm_association: Vec::new(),
            ht20: None,
            vht: None,
            he: None,
            eht: None,
            ap_phy: None,
        })
    }
    /// The negotiated 6 GHz plan of a `prepare_6ghz` join.
    pub(crate) fn six_ghz(&self) -> Option<&narf_wireless::association::six_ghz::SixGhzPlan> {
        self.common.six_ghz()
    }
    pub(crate) fn management_rate(&self) -> LegacyRate {
        LegacyRate::lowest(self.common.legacy_rates().1)
    }
    pub(crate) fn offer_ht20(
        &mut self,
        info: super::firmware_transport::RadioInfo,
        bss: &ScanBss,
        permission: TxPermission,
    ) -> Result<(), super::firmware_transport::Error> {
        if self.wmm.is_none() || !info.capabilities.phy.ht {
            return if permission.secondary_channel().is_some() {
                Err(super::firmware_transport::Error::UnsupportedFirmware)
            } else {
                Ok(())
            };
        }
        let mut ies = bss.information_elements.as_slice();
        let mut offered = false;
        while !ies.is_empty() {
            let end = 2 + usize::from(ies[1]); // common/WMM preparation validated extents
            offered |= matches!(ies[0], 45 | 61);
            ies = &ies[end..];
        }
        if offered {
            self.ht20 = Some(
                super::ht20::Profile::prepare(info, bss)?
                    .with_secondary(permission.secondary_channel())?,
            );
        } else if permission.secondary_channel().is_some() {
            return Err(super::firmware_transport::Error::UnsupportedFirmware);
        }
        Ok(())
    }
    pub(crate) fn ht20(&self) -> Option<super::ht20::Profile> {
        self.ht20
    }
    pub(crate) fn transmit_streams(&self) -> u8 {
        self.vht.map_or_else(
            || self.ht20.map_or(1, super::ht20::Profile::transmit_streams),
            super::vht::Profile::transmit_streams,
        )
    }
    pub fn start_authentication(&mut self) -> Result<&[u8], Error> {
        self.common.start_authentication()
    }
    /// SAE with a cached PMKSA: Open System authentication and the PMKID
    /// in the association request (`JoinPlan::start_pmksa_authentication`).
    pub fn start_pmksa_authentication(&mut self, pmkid: [u8; 16]) -> Result<&[u8], Error> {
        self.common.start_pmksa_authentication(pmkid)
    }
    pub fn authentication_response(&mut self, bytes: &[u8]) -> Result<Option<&[u8]>, Error> {
        let typed_phy = self.common.offered_phy().is_some();
        let Some(request) = self.common.authentication_response(bytes)? else {
            return Ok(None);
        };
        if self.wmm.is_none() {
            return Ok(Some(request));
        }
        self.wmm_association.clear();
        self.wmm_association.extend_from_slice(request);
        if let Some(profile) = self.ht20.filter(|_| !typed_phy) {
            self.wmm_association
                .extend_from_slice(&profile.request_ie());
        }
        self.wmm_association.extend_from_slice(&wmm::INFORMATION);
        Ok(Some(&self.wmm_association))
    }
    /// Bind `session`'s first Commit (shared `start_sae_authentication`).
    pub fn start_sae_authentication(
        &mut self,
        session: &narf_wireless::sae::SaeSession,
    ) -> Result<&[u8], Error> {
        self.common.start_sae_authentication(session)
    }
    /// One SAE Authentication receipt. `SaeOutcome::Transmit` sends a Commit
    /// retry or our Confirm; `SaeOutcome::Associate` is the accepted SAE's
    /// association request, extended exactly like the open/PSK request
    /// (WMM Information, untyped HT Capabilities).
    pub fn sae_authentication_response(
        &mut self,
        bytes: &[u8],
        session: &mut narf_wireless::sae::SaeSession,
    ) -> Result<Option<SaeOutcome>, Error> {
        use narf_wireless::association::SaeStep;
        let typed_phy = self.common.offered_phy().is_some();
        let request = match self.common.sae_authentication_response(bytes, session)? {
            SaeStep::Ignored => return Ok(None),
            SaeStep::Transmit(frame) => return Ok(Some(SaeOutcome::Transmit(frame.to_vec()))),
            SaeStep::Associate(request) => request.to_vec(),
        };
        if self.wmm.is_none() {
            return Ok(Some(SaeOutcome::Associate(request)));
        }
        let mut out = request;
        if let Some(profile) = self.ht20.filter(|_| !typed_phy) {
            out.extend_from_slice(&profile.request_ie());
        }
        out.extend_from_slice(&wmm::INFORMATION);
        Ok(Some(SaeOutcome::Associate(out)))
    }
    /// The request goes out as a Reassociation Request (roaming).
    pub fn expect_reassociation(&mut self) {
        self.common.expect_reassociation();
    }
    pub fn association_response(&mut self, bytes: &[u8]) -> Result<Option<u16>, Error> {
        let Some(aid) = self.common.association_response(bytes)? else {
            return Ok(None);
        };
        if self.wmm.is_some() {
            // Common receipt already bound peer, subtype, status, AID and
            // legacy rates. An unrelated frame cannot change QoS admission.
            match bytes.get(30..).map(wmm::Parameters::parse) {
                Some(Ok(Some(parameters))) => self.wmm = Some(parameters),
                _ => {
                    self.cancel();
                    return Err(Error::Protocol);
                }
            }
        }
        if let Some(six) = self.common.six_ghz() {
            // The shared receipt already required exactly one HE
            // Capabilities/Operation and no HT/VHT element.
            match super::he::Profile::from_he(six.he(), &bytes[30..], true) {
                Ok(profile) => self.he = Some(profile),
                Err(_) => {
                    self.cancel();
                    return Err(Error::Protocol);
                }
            }
            // EHT on top of the 6 GHz HE profile, when the plan negotiated it.
            self.eht = match six.eht() {
                Some(e) => match super::eht::Profile::from_eht(e, six.he()) {
                    Ok(profile) => Some(profile),
                    Err(_) => {
                        self.cancel();
                        return Err(Error::Protocol);
                    }
                },
                None => None,
            };
        } else if let Some(n) = self.common.negotiated_phy() {
            if n.vht().is_none() {
                let width = match n.width() {
                    narf_wireless::association::phy::Width::Twenty => 0,
                    narf_wireless::association::phy::Width::Forty => 1,
                    narf_wireless::association::phy::Width::Eighty
                    | narf_wireless::association::phy::Width::OneSixty => {
                        self.cancel();
                        return Err(Error::Protocol);
                    }
                };
                self.ht20 = Some(super::ht20::Profile::from_shared(n.ht(), width));
            } else {
                let profile =
                    match self
                        .common
                        .offered_phy()
                        .ok_or(Error::Protocol)
                        .and_then(|offer| {
                            super::vht::Profile::negotiated(n, offer, &bytes[30..])
                                .map_err(|_| Error::Protocol)
                        }) {
                        Ok(profile) => profile,
                        Err(_) => {
                            self.cancel();
                            return Err(Error::Protocol);
                        }
                    };
                self.ht20 = Some(super::ht20::Profile::from_shared(n.ht(), profile.width()));
                self.vht = Some(profile);
            }
            self.he = if n.he().is_some() {
                match super::he::Profile::negotiated(n, &bytes[30..], self.channel > 14) {
                    Ok(profile) => Some(profile),
                    Err(_) => {
                        self.cancel();
                        return Err(Error::Protocol);
                    }
                }
            } else {
                None
            };
            // EHT on top of HE, when the plan negotiated it.
            self.eht = if n.eht().is_some() {
                match super::eht::Profile::negotiated(n) {
                    Ok(profile) => Some(profile),
                    Err(_) => {
                        self.cancel();
                        return Err(Error::Protocol);
                    }
                }
            } else {
                None
            };
            self.ap_phy = Some(narf_wireless::association::phy::ApElements::parse(
                &bytes[30..],
            )?);
        } else if let Some(offered) = self.ht20 {
            match super::ht20::Profile::parse(&bytes[30..], self.channel)
                .and_then(|p| p.with_secondary(offered.negotiated_secondary()))
            {
                Ok(profile) => self.ht20 = Some(profile),
                Err(_) => {
                    self.cancel();
                    return Err(Error::Protocol);
                }
            }
        }
        Ok(Some(aid))
    }
    pub fn cancel(&mut self) {
        self.wmm = None;
        self.ht20 = None;
        self.vht = None;
        self.he = None;
        self.eht = None;
        self.ap_phy = None;
        self.wmm_association.clear();
        self.common.cancel();
    }
    pub(crate) fn wmm(&self) -> Option<wmm::Parameters> {
        self.wmm
    }
    pub(crate) fn vht(&self) -> Option<super::vht::Profile> {
        self.vht
    }
    pub(crate) fn he(&self) -> Option<super::he::Profile> {
        self.he
    }
    pub(crate) fn eht(&self) -> Option<super::eht::Profile> {
        self.eht
    }
    pub(crate) fn ap_phy(&self) -> Option<narf_wireless::association::phy::ApElements> {
        self.ap_phy
    }
    pub(crate) fn phy_channel(&self) -> Option<(u8, u8)> {
        let n = self.common.negotiated_phy()?;
        let width = match n.width() {
            narf_wireless::association::phy::Width::Twenty => 0,
            narf_wireless::association::phy::Width::Forty => 1,
            narf_wireless::association::phy::Width::Eighty => 2,
            narf_wireless::association::phy::Width::OneSixty => 3,
        };
        Some((width, n.center_channel()))
    }
    pub(crate) fn append_sme_ies(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.common.append_sme_ies(bytes)
    }
    /// Enable the firmware AP peer as Linux mt76_connac_mcu_sta_cmd does.
    /// Firmware CONN_STATE_PORT_SECURE enables packet processing; the host
    /// MLME/RSNA state and copy-time RX gate still own data authorization.
    pub fn peer_record(&self, aid: u16, associated: bool) -> Result<Vec<u8>, Error> {
        self.peer_record_on(Link::HOME, aid, associated)
    }
    /// `peer_record` for the peer WCID owned by `link`'s vif (Linux
    /// `mt76_connac_mcu_alloc_sta_req`: `bss_idx = mvif->idx`,
    /// `muar_idx = omac_idx`; `mt76_connac_mcu_wtbl_generic_tlv`:
    /// `muar_idx = omac_idx`).
    pub(crate) fn peer_record_on(
        &self,
        link: Link,
        aid: u16,
        associated: bool,
    ) -> Result<Vec<u8>, Error> {
        if aid > 2007 || associated && aid == 0 {
            return Err(Error::Protocol);
        }
        if self.phase() == Phase::Failed
            || associated && self.phase() != (Phase::Associated { aid })
        {
            return Err(Error::Busy);
        }
        if !associated && aid != 0 {
            return Err(Error::Protocol);
        }
        let mut out = vec![0u8; 8];
        out[0] = link.bss();
        out[1] = link.peer();
        out[2] = 5;
        out[4] = 1; // peer WCID (1 for HOME), five TLVs, append
        out[5] = link.omac();
        let basic = tlv(&mut out, 0, 20);
        out[basic + 4..basic + 8].copy_from_slice(&0x10002u32.to_le_bytes());
        out[basic + 8] = 2; // CONN_STATE_PORT_SECURE for an enabled firmware peer.
        out[basic + 9] = u8::from(associated && self.wmm.is_some());
        out[basic + 10..basic + 12].copy_from_slice(&aid.to_le_bytes());
        out[basic + 12..basic + 18].copy_from_slice(&self.peer);
        out[basic + 18..basic + 20]
            .copy_from_slice(&(if associated { 1u16 } else { 3 }).to_le_bytes());
        let phy = tlv(&mut out, 0x15, 12);
        let six = self.common.six_ghz();
        let five =
            six.is_some() || super::channel::band(self.channel) == Some(super::channel::Band::Ghz5);
        let (rates, basic) = self.common.legacy_rates();
        let basic_rates = if five { basic >> 4 } else { basic };
        out[phy + 4..phy + 6].copy_from_slice(&basic_rates.to_le_bytes());
        out[phy + 6] = if five { 8 } else { 3 }; // OFDM / HR-DSSS | ERP.
        let ra = tlv(&mut out, 1, 16);
        out[ra + 4..ra + 6].copy_from_slice(&((rates & 15) | ((rates >> 4) << 6)).to_le_bytes());
        let state = tlv(&mut out, 7, 12);
        // mt7921_mac_sta_add starts at MT76_STA_INFO_STATE_NONE (0), not
        // AUTH (1); the successful association update uses ASSOC (2).
        out[state + 8] = if associated { 2 } else { 0 };
        let wtbl = tlv(&mut out, 13, 12); // outer TLV + eight-byte WTBL request
        out[wtbl + 4] = link.peer();
        out[wtbl + 5] = 1;
        out[wtbl + 6] = 3;
        let generic = tlv(&mut out, 0, 20);
        out[generic + 4..generic + 10].copy_from_slice(&self.peer);
        out[generic + 10] = link.omac();
        out[generic + 13] = u8::from(associated && self.wmm.is_some());
        out[generic + 16..generic + 18].copy_from_slice(&aid.to_le_bytes());
        let rx = tlv(&mut out, 1, 12);
        out[rx + 5..rx + 8].fill(1); // RCA1, RCA2, RV
        let trans = tlv(&mut out, 6, 8);
        out[trans + 4] = 1;
        out[trans + 6] = 1; // to-DS, no RX translation
        let length = (out.len() - wtbl) as u16;
        out[wtbl + 2..wtbl + 4].copy_from_slice(&length.to_le_bytes());
        if let Some(profile) = self.ht20.filter(|_| associated) {
            out[phy + 6] |= 1 << 4; // PHY_TYPE_BIT_HT, without VHT/HE.
            out[phy + 7] = profile.ampdu();
            out[ra + 6..ra + 16].copy_from_slice(&profile.transmit_mcs_mask());
            let ht = tlv(&mut out, 2, 12); // nested WTBL_HT.
            out[ht + 4] = 1;
            out[ht + 5] = u8::from(profile.transmit_ldpc());
            out[ht + 6] = profile.ampdu() & 3;
            out[ht + 7] = profile.ampdu() >> 2;
            let smps = tlv(&mut out, 13, 8); // nested WTBL_SMPS.
            out[smps + 4] = u8::from(profile.dynamic_smps());
            out[wtbl + 6] = 5;
            if let Some(vht) = self.vht {
                out[phy + 6] |= 1 << 5;
                out[state + 9] = vht.state();
                out[ht + 6] = (profile.ampdu() & 3).max(vht.ampdu_factor());
                out.extend_from_slice(&vht.wtbl());
                out[wtbl + 6] += 1;
            }
            let length = (out.len() - wtbl) as u16;
            out[wtbl + 2..wtbl + 4].copy_from_slice(&length.to_le_bytes());
            let ht = tlv(&mut out, 9, 8); // top-level STA_REC_HT.
            out[ht + 4..ht + 6].copy_from_slice(&profile.peer_capability().to_le_bytes());
            out[2] += 1;
            if let Some(vht) = self.vht {
                out.extend_from_slice(&vht.sta());
                out[2] += 1;
            }
            // mt76_connac_mcu_sta_amsdu_tlv: STA_REC_HW_AMSDU (15) after
            // HT/VHT for every HT station; eight subframes, the large MPDU
            // size flag at agg.max_amsdu_len >= 7991, enabled.
            let max_amsdu = self
                .vht
                .map_or(profile.max_amsdu_len(), |vht| vht.max_amsdu_len());
            let amsdu = tlv(&mut out, 15, 8);
            out[amsdu + 4] = 8;
            out[amsdu + 5] = u8::from(max_amsdu >= 7991);
            out[amsdu + 6] = 1;
            out[2] += 1;
            // mt76_connac_mcu_sta_tlv: STA_REC_HE and STA_REC_HE_V2 after
            // HW_AMSDU, and PHY_TYPE_BIT_HE (get_phy_mode_v2) for an HE peer.
            if let Some(he) = self.he {
                out[phy + 6] |= super::he::PHY_TYPE_BIT_HE;
                out.extend_from_slice(&he.sta());
                out.extend_from_slice(&he.sta_v2());
                out[2] += 2;
            }
            // mt7925_mcu_sta_eht_tlv: STA_REC_EHT after HE/HE_V2, and
            // PHY_TYPE_BIT_BE (get_phy_mode_v2) for an EHT peer.
            if let Some(eht) = self.eht {
                out[phy + 6] |= super::eht::PHY_TYPE_BIT_BE;
                out.extend_from_slice(&eht.sta());
                out[2] += 1;
            }
        } else if let (Some(six), Some(he), true) = (six, self.he, associated) {
            // mt76_connac_mcu_sta_cmd for a 6 GHz HE peer: no HT/VHT
            // capability, so WTBL_HT/WTBL_VHT come from he_6ghz_capa
            // (mt76_connac_mcu_wtbl_ht_tlv), STA_REC_PHY.ampdu stays 0 (it is
            // the absent HT cap's), and mt76_connac_mcu_sta_tlv sends
            // HW_AMSDU, HE, HE_V2 and STA_REC_HE_6G.
            let peer = six.peer_capability();
            let (af, mm) = super::six_ghz::wtbl_ht_factors(peer);
            out[phy + 6] |= super::he::PHY_TYPE_BIT_HE;
            let ht = tlv(&mut out, 2, 12); // nested WTBL_HT.
            out[ht + 4] = 1;
            out[ht + 6] = af;
            out[ht + 7] = mm;
            let vht = tlv(&mut out, 3, 12); // nested WTBL_VHT, vht = true.
            out[vht + 6] = 1;
            // WTBL_SMPS: a station's AP is IEEE80211_SMPS_OFF
            // (ieee80211_update_from_he_6ghz_capa).
            tlv(&mut out, 13, 8);
            out[wtbl + 6] = 6;
            let length = (out.len() - wtbl) as u16;
            out[wtbl + 2..wtbl + 4].copy_from_slice(&length.to_le_bytes());
            let amsdu = tlv(&mut out, 15, 8);
            out[amsdu + 4] = 8;
            out[amsdu + 5] = u8::from(super::six_ghz::large_mpdu(peer));
            out[amsdu + 6] = 1;
            out.extend_from_slice(&he.sta());
            out.extend_from_slice(&he.sta_v2());
            out.extend_from_slice(&super::six_ghz::sta_he_6g(peer));
            out[2] += 4;
            // mt7925_mcu_sta_eht_tlv: STA_REC_EHT after the 6 GHz HE
            // records, and PHY_TYPE_BIT_BE for an EHT peer.
            if let Some(eht) = self.eht {
                out[phy + 6] |= super::eht::PHY_TYPE_BIT_BE;
                out.extend_from_slice(&eht.sta());
                out[2] += 1;
            }
        }
        Ok(out)
    }

    /// Emits a completed station record for WCID 1 containing CCMP-128
    /// key installation and CONN_STATE_PORT_SECURE.
    pub fn secure_peer_record(&self, aid: u16, key: &[u8]) -> Result<Vec<u8>, Error> {
        self.secure_peer_record_on(Link::HOME, aid, key)
    }
    pub(crate) fn secure_peer_record_on(
        &self,
        link: Link,
        aid: u16,
        key: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.secure_peer_record_cipher_on(link, aid, key, narf_wireless::rsn::CIPHER_CCMP_128)
    }
    /// `secure_peer_record_on` for the negotiated pairwise `cipher`.
    pub(crate) fn secure_peer_record_cipher_on(
        &self,
        link: Link,
        aid: u16,
        key: &[u8],
        cipher: u8,
    ) -> Result<Vec<u8>, Error> {
        let (mcu, len) = mcu_data_cipher(cipher).ok_or(Error::UnsupportedSecurity)?;
        if self.security == SecurityMode::Open || key.len() != len {
            return Err(Error::UnsupportedSecurity);
        }
        let mut out = self.peer_record_on(link, aid, true)?;
        out[16] = 2; // STA_REC_BASIC.CONN_STATE_PORT_SECURE
        out[64] = 2; // STA_REC_STATE.CONN_STATE_PORT_SECURE
        out[2] += 1; // 6 TLVs
        let sec = tlv(&mut out, STA_REC_KEY_V2, 44);
        out[sec + 4] = 0; // enum set_key_cmd::SET_KEY, copied verbatim by Linux.
        out[sec + 5] = 1; // n_cipher = 1
        out[sec + 8] = mcu;
        out[sec + 9] = 36; // cipher_len
        out[sec + 10] = 0; // key_id = 0
        out[sec + 11] = len as u8;
        out[sec + 12..sec + 12 + len].copy_from_slice(key);
        Ok(out)
    }

    /// CONNAC3 station-update inputs for [`Self::peer_record_uni_on`],
    /// in `mt7925_mcu_sta_cmd` order (Linux v7.0-rc7
    /// `mt7925/mcu.c:1977-2007`: BASIC, PHY, HT, VHT, UAPSD, AMSDU,
    /// HE, HE_6G, EHT, rate-ctrl, STATE_V2, MLD/EHT MLD, HDR_TRANS).
    /// The PHY, RA and STATE_V2 inputs are always produced; the
    /// capability run (`cap_tlvs`) carries HT/VHT/AMSDU/HE_V2/HE_6G/
    /// EHT only for what the plan negotiated, and only when
    /// `associated`: mac80211 fills `link_sta`'s HT/VHT/HE/EHT/6 GHz
    /// capabilities from the association response, so the
    /// pre-association add (`MT76_STA_INFO_STATE_NONE`) has none —
    /// the same gate `peer_record_on` puts on its HT arm. The legacy
    /// rates and basic set are known before authentication
    /// (`ieee80211_mgd_setup_link_sta`, `net/mac80211/mlme.c:5739-
    /// 5797`), so PHY and RA carry them in both records.
    ///
    /// Not emitted, matching upstream for a station: UAPSD
    /// (`mt76_connac_mcu_sta_uapsd` returns unless the vif is an AP)
    /// and the CONNAC2 `STA_REC_HE` (`mt7925_mcu_sta_he_tlv`,
    /// `mt7925/mcu.c:1636-1642`, sends only `STA_REC_HE_V2`).
    pub(crate) fn uni_sta_caps(&self, associated: bool) -> UniStaCaps {
        use crate::mt7925::mcu;
        let six = self.common.six_ghz();
        let five =
            six.is_some() || super::channel::band(self.channel) == Some(super::channel::Band::Ghz5);
        // `link_conf->basic_rates` / `link_sta->supp_rates[band]` index
        // the band's sband table: 12 entries on 2.4 GHz, the 8 OFDM
        // entries on 5/6 GHz (as in `peer_record_on`).
        let (rates, basic) = self.common.legacy_rates();
        let (rates, basic) = if five {
            (rates >> 4, basic >> 4)
        } else {
            (rates, basic)
        };
        // mt76_connac_get_phy_mode_v2 (`mt76_connac_mcu.c:791-845`).
        let mut phy_type = if five {
            mcu::PHY_TYPE_BIT_OFDM
        } else {
            mcu::PHY_TYPE_BIT_HR_DSSS | mcu::PHY_TYPE_BIT_ERP
        };
        let (mut af, mut mm) = (0u8, 0u8);
        let mut rx_mcs_bitmask = [0u8; 10];
        let mut vht_opmode = 0;
        let mut out = Vec::new();
        if let Some(profile) = self.ht20.filter(|_| associated) {
            // mt7925_mcu_sta_ht_tlv: `link_sta->ht_cap.cap`.
            phy_type |= mcu::PHY_TYPE_BIT_HT;
            af = profile.ampdu() & 0x03;
            mm = profile.ampdu() >> 2;
            push_uni_tlv::<{ mcu::STA_REC_HT_TLV_SIZE }>(&mut out, |b| {
                mcu::encode_sta_rec_ht_tlv(profile.peer_capability(), b)
            });
            let mut max_amsdu = profile.max_amsdu_len();
            if let Some(vht) = self.vht {
                // mt7925_mcu_sta_vht_tlv: the same 16-byte
                // `sta_rec_vht` the CONNAC2 record carries. PHY takes
                // the larger A-MPDU exponent (`mt7925/mcu.c:1790-
                // 1795`); STATE_V2 the operating width and NSS.
                // get_phy_mode_v2 sets the VHT bit on 5/6 GHz only.
                if five {
                    phy_type |= mcu::PHY_TYPE_BIT_VHT;
                }
                af = af.max(vht.ampdu_factor());
                out.extend_from_slice(&vht.sta());
                vht_opmode = mcu::sta_state_v2_vht_opmode(vht.width(), vht.transmit_streams());
                max_amsdu = vht.max_amsdu_len();
            }
            // mac80211 eht.c: on 2.4 GHz the EHT MAC Maximum MPDU
            // Length replaces the HT value (`net/mac80211/eht.c:80-
            // 102`); VHT/HE set it on 5/6 GHz.
            if let (false, Some(eht)) = (five, self.eht) {
                max_amsdu = eht.max_amsdu_len_24();
            }
            push_uni_tlv::<{ mcu::STA_REC_HW_AMSDU_TLV_SIZE }>(&mut out, |b| {
                mcu::encode_sta_rec_amsdu_tlv(mcu::amsdu_max_mpdu_size(max_amsdu), b)
            });
            if let Some(he) = self.he {
                phy_type |= mcu::PHY_TYPE_BIT_HE;
                out.extend_from_slice(&he.sta_v2());
            }
            if let Some(eht) = self.eht {
                phy_type |= mcu::PHY_TYPE_BIT_BE;
                out.extend_from_slice(&eht.sta());
            }
            // mt7925_mcu_sta_rate_ctrl_tlv: `ht_cap.mcs.rx_mask`, the
            // same mask the CONNAC2 RA record carries.
            rx_mcs_bitmask = profile.transmit_mcs_mask();
        } else if let (Some(six), Some(he), true) = (six, self.he, associated) {
            // A 6 GHz HE peer: no HT/VHT capability (`link_sta->
            // vht_cap` stays zero), `he_6ghz_capa` set.
            let peer = six.peer_capability();
            let capa = Some(peer).filter(|p| p.bits() != 0);
            phy_type |= mcu::PHY_TYPE_BIT_HE;
            if let Some(peer) = capa {
                // mt7925_mcu_sta_vht_tlv: sent for the 6 GHz
                // capability alone, all zero (`mt7925/mcu.c:1709-
                // 1711`). PHY takes both A-MPDU fields from the band
                // capability (`mt7925/mcu.c:1797-1802`).
                push_uni_tlv::<{ mcu::STA_REC_VHT_TLV_SIZE }>(&mut out, |b| {
                    mcu::encode_sta_rec_vht_tlv(0, 0, 0, b)
                });
                (af, mm) = super::six_ghz::wtbl_ht_factors(peer);
            }
            // ieee80211_update_from_he_6ghz_capa (`net/mac80211/he.c:
            // 40-51`): agg.max_amsdu_len from the band capability's
            // Maximum MPDU Length.
            let max_amsdu = match peer.max_mpdu_len() {
                2 => 11454,
                1 => 7991,
                _ => 3895,
            };
            push_uni_tlv::<{ mcu::STA_REC_HW_AMSDU_TLV_SIZE }>(&mut out, |b| {
                mcu::encode_sta_rec_amsdu_tlv(mcu::amsdu_max_mpdu_size(max_amsdu), b)
            });
            out.extend_from_slice(&he.sta_v2());
            if let Some(peer) = capa {
                push_uni_tlv::<{ mcu::STA_REC_HE_6G_TLV_SIZE }>(&mut out, |b| {
                    mcu::encode_sta_rec_he_6g_tlv(peer.bits(), b)
                });
            }
            if let Some(eht) = self.eht {
                phy_type |= mcu::PHY_TYPE_BIT_BE;
                out.extend_from_slice(&eht.sta());
            }
        }
        UniStaCaps {
            phy: mcu::UniStaPhy {
                basic_rate: basic,
                phy_type,
                ampdu_factor: af,
                density: mm,
            },
            cap_tlvs: out,
            ra: mcu::UniStaRa {
                legacy: mcu::ra_legacy(rates, !five),
                rx_mcs_bitmask,
            },
            vht_opmode,
        }
    }

    /// UNI station update for `link`'s peer (MT7925/CONNAC3):
    /// `mt7925_mcu_sta_update` → `mt7925_mcu_sta_cmd`
    /// (`MCU_UNI_CMD(STA_REC_UPDATE)`).
    ///
    /// Same guards as [`Self::peer_record_on`]: aid range, phase,
    /// and the associated/aid agreement. The body is
    /// `sta_req_hdr` + BASIC + PHY + the negotiated capability run +
    /// RA + STATE_V2 (+ MLD once associated, + EHT MLD when `mld`
    /// names an MLD vif) + HDR_TRANS, built by
    /// `crate::mt7925::mcu::build_uni_sta_update_req` from
    /// [`Self::uni_sta_caps`]. BASIC carries `CONNECTION_INFRA_AP`:
    /// for a station vif `mt76_connac_mcu_sta_basic_tlv`
    /// (`mt76_connac_mcu.c:410-418`) describes the peer, the AP
    /// (`CONNECTION_INFRA_STA` is the BSS record's type). The
    /// caller sends one such message per active link, primary
    /// first; the CONNAC2 WTBL nested TLVs of `peer_record_on`
    /// have no UNI-station-update counterpart (WTBL programming on
    /// 7925 is a separate WTBL-update path).
    pub(crate) fn peer_record_uni_on(
        &self,
        link: Link,
        aid: u16,
        associated: bool,
        mld: Option<crate::mt7925::mcu::MldLinks>,
    ) -> Result<Vec<u8>, Error> {
        if aid > 2007 || associated && aid == 0 {
            return Err(Error::Protocol);
        }
        if self.phase() == Phase::Failed
            || associated && self.phase() != (Phase::Associated { aid })
        {
            return Err(Error::Busy);
        }
        if !associated && aid != 0 {
            return Err(Error::Protocol);
        }
        let caps = self.uni_sta_caps(associated);
        let params = crate::mt7925::mcu::UniStaParams {
            bss_idx: link.bss(),
            wcid_idx: u16::from(link.peer()),
            omac_idx: link.omac(),
            conn_type: crate::mt7925::mcu::CONN_TYPE_INFRA_AP,
            conn_state: crate::mt7925::mcu::CONN_STATE_PORT_SECURE,
            aid,
            peer_addr: self.peer,
            qos: associated && self.wmm.is_some(),
            newly: !associated,
            state: if associated {
                crate::mt7925::mcu::STA_STATE_ASSOC
            } else {
                crate::mt7925::mcu::STA_STATE_NONE
            },
            phy: caps.phy,
            cap_tlvs: &caps.cap_tlvs,
            ra: caps.ra,
            vht_opmode: caps.vht_opmode,
            hdr_trans: crate::mt7925::mcu::UniStaHdrTrans::STATION,
            mld,
        };
        Ok(crate::mt7925::mcu::build_uni_sta_update_req(&params))
    }

    /// UNI station remove for `link`'s peer (MT7925/CONNAC3):
    /// `sta_req_hdr` + `STA_REC_REMOVE` + bare `STA_REC_MLD_OFF`
    /// (`mt7925/mcu.c:2237-2244`). No phase guard: removal is valid
    /// from any phase, including after a failed association.
    pub(crate) fn sta_remove_uni_on(&self, link: Link) -> Vec<u8> {
        let _ = self;
        sta_remove_uni_record(link)
    }

    /// UNI pairwise key install for `link`'s peer (MT7925/CONNAC3):
    /// its own `STA_REC_UPDATE` carrying a single `STA_REC_KEY_V3`
    /// (`mt7925_mcu_add_key`, `mt7925/mcu.c:1403-1423`) — NOT the
    /// CONNAC2 shape, which appends `STA_REC_KEY_V2` to the full
    /// station record. Same guards as `peer_record_uni_on` with
    /// `associated = true` (aid range + `Phase::Associated`); the
    /// key itself is built by `pairwise_key_record_uni_on`.
    pub(crate) fn secure_peer_record_uni_on(
        &self,
        link: Link,
        aid: u16,
        key: &[u8],
        cipher: u8,
    ) -> Result<Vec<u8>, Error> {
        if aid > 2007 || aid == 0 {
            return Err(Error::Protocol);
        }
        if self.phase() == Phase::Failed || self.phase() != (Phase::Associated { aid }) {
            return Err(Error::Busy);
        }
        pairwise_key_record_uni_on(link, key, cipher, self.peer)
    }

    /// UNI group-key install for `link`'s BMC WCID (MT7925/CONNAC3):
    /// its own `STA_REC_UPDATE` with one `STA_REC_KEY_V3` (the
    /// vif-sta branch of `mt7925_mcu_sta_key_tlv`:
    /// `tx_key = key_type = 0`, `peer_addr` = the BSSID).
    /// `key_id` is the GTK index; same suite gate as the pairwise
    /// record. Pairwise keys go through
    /// `secure_peer_record_uni_on`, never here.
    pub(crate) fn key_record_uni_on(
        link: Link,
        wcid: u8,
        key_id: u8,
        key: &[u8],
        cipher: u8,
        peer_addr: [u8; 6],
    ) -> Result<Vec<u8>, Error> {
        use narf_wireless::rsn;
        if wcid != link.bmc() || key_id > 3 {
            return Err(Error::UnsupportedSecurity);
        }
        if !matches!(
            cipher,
            rsn::CIPHER_CCMP_128
                | rsn::CIPHER_CCMP_256
                | rsn::CIPHER_GCMP_128
                | rsn::CIPHER_GCMP_256
        ) || key.len() != rsn::data_cipher_key_len(cipher).ok_or(Error::UnsupportedSecurity)?
        {
            return Err(Error::UnsupportedSecurity);
        }
        let cipher_id = connac3_cipher_for_suite(cipher).ok_or(Error::UnsupportedSecurity)?;
        // Infallible after the guards above (the key length is
        // already validated to 16 or 32 bytes).
        crate::mt7925::mcu::build_uni_sta_key_req(&crate::mt7925::mcu::UniStaKeyParams {
            bss_idx: link.bss(),
            wcid_idx: u16::from(wcid),
            omac_idx: link.omac(),
            add: true,
            pairwise: false,
            peer_addr,
            cipher_id,
            key_id,
            key,
        })
        .ok_or(Error::UnsupportedSecurity)
    }

    /// UNI key removal for `link`'s `wcid` (MT7925/CONNAC3):
    /// `STA_REC_UPDATE` with one `STA_REC_KEY_V3`, `add = 0`
    /// (`mt7925_mcu_sta_key_tlv` with `cmd != SET_KEY`). No phase
    /// guard: removal is valid from any phase. `peer_addr` is the
    /// AP address for the pairwise WCID, the BSSID for the BMC
    /// WCID — the same value on a station link.
    pub(crate) fn key_remove_uni_on(link: Link, wcid: u8, peer_addr: [u8; 6]) -> Vec<u8> {
        // Infallible by construction: empty key, `add = false`.
        crate::mt7925::mcu::build_uni_sta_key_req(&crate::mt7925::mcu::UniStaKeyParams {
            bss_idx: link.bss(),
            wcid_idx: u16::from(wcid),
            omac_idx: link.omac(),
            add: false,
            pairwise: wcid == link.peer(),
            peer_addr,
            cipher_id: 0,
            key_id: 0,
            key: &[],
        })
        .unwrap_or_default()
    }

    /// UNI IGTK install for `link`'s BMC WCID (MT7925/CONNAC3):
    /// the BIP batch (`mt7925/mcu.c:1372-1377`) — one
    /// `STA_REC_KEY_V3` with `cipher_id = BIP_CMAC_128`,
    /// `key = GTK(16) || IGTK(16)`, `key_id` = the GTK index.
    /// Only the AES-CMAC IGTK is a hardware key (as for the
    /// CONNAC2 record). Upstream copies exactly 16 bytes of the
    /// stored GTK, so the group cipher must be a 16-byte-key
    /// suite (CCMP-128/GCMP-128); a 256-bit group cipher fails
    /// closed here rather than installing a truncated GTK.
    pub(crate) fn igtk_record_uni_on(
        link: Link,
        gtk_id: u8,
        gtk: &[u8],
        group_cipher: u8,
        igtk: &[u8],
        peer_addr: [u8; 6],
    ) -> Result<Vec<u8>, Error> {
        use crate::mt7925::mcu::CONNAC3_CIPHER_BIP_CMAC_128;
        use narf_wireless::rsn;
        if gtk_id > 3
            || gtk.len() != 16
            || igtk.len() != 16
            || !matches!(group_cipher, rsn::CIPHER_CCMP_128 | rsn::CIPHER_GCMP_128)
        {
            return Err(Error::UnsupportedSecurity);
        }
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(gtk);
        key[16..].copy_from_slice(igtk);
        // Infallible after the guards above (the 32-byte batch is
        // assembled here, never over the encoder's cap).
        crate::mt7925::mcu::build_uni_sta_key_req(&crate::mt7925::mcu::UniStaKeyParams {
            bss_idx: link.bss(),
            wcid_idx: u16::from(link.bmc()),
            omac_idx: link.omac(),
            add: true,
            pairwise: false,
            peer_addr,
            cipher_id: CONNAC3_CIPHER_BIP_CMAC_128,
            key_id: gtk_id,
            key: &key,
        })
        .ok_or(Error::UnsupportedSecurity)
    }
}
/// The VIF's BMC WCID (19), used for received group keys. Linux uses the
/// station's AP address for this record, not a fabricated multicast peer.
pub fn group_record(peer: [u8; 6], aid: u16) -> Result<Vec<u8>, Error> {
    group_record_on(Link::HOME, peer, aid)
}
/// `group_record` for `link`'s vif BMC WCID (19 - idx) on its BSS.
pub(crate) fn group_record_on(link: Link, peer: [u8; 6], aid: u16) -> Result<Vec<u8>, Error> {
    if !unicast(peer) || !(1..=2007).contains(&aid) {
        return Err(Error::InvalidBss);
    }
    let mut out = vec![0; 8];
    out[0] = link.bss();
    out[1] = link.bmc();
    out[2] = 1;
    out[4] = 1;
    out[5] = 0xe; // VIF/BMC MUAR, not a peer station's OMAC.
    let wtbl = tlv(&mut out, 13, 12);
    out[wtbl + 4..wtbl + 8].copy_from_slice(&[link.bmc(), 1, 3, 0]);
    let generic = tlv(&mut out, 0, 20);
    out[generic + 4..generic + 10].copy_from_slice(&peer);
    out[generic + 10] = 0xe;
    let rx = tlv(&mut out, 1, 12);
    out[rx + 5..rx + 8].fill(1);
    let trans = tlv(&mut out, 6, 8);
    out[trans + 4..trans + 7].copy_from_slice(&[1, 0, 1]);
    out[wtbl + 2..wtbl + 4].copy_from_slice(&52u16.to_le_bytes());
    Ok(out)
}

/// Install/remove one CCMP-128 key without replaying the peer/WTBL state.
/// WCID 1 is pairwise key zero; WCID 19 holds the VIF's indexed GTKs.
/// Install the AES-CMAC IGTK on the VIF's BMC WCID 19 (Linux v7.2
/// mt7921/main.c `mt7921_set_key`: a group key with `sta == NULL` uses
/// `mvif->sta`, `hw_key_idx2`, `IEEE80211_KEY_FLAG_GENERATE_MMIE`).
/// mt76_connac_mcu.c `mt76_connac_mcu_sta_key_tlv` sends the full
/// two-entry `sta_rec_sec` (len 80, n_cipher 2): `key[0]` repeats the last
/// CCMP group key stored for the BIP batch update (`sta_key_conf`, the
/// GTK and its index) and `key[1]` carries `MCU_CIPHER_BIP_CMAC_128` with
/// the IGTK (its `key_id` is left zero by Linux).
pub fn igtk_record(gtk_id: u8, gtk: &[u8], igtk: &[u8]) -> Result<Vec<u8>, Error> {
    igtk_record_on(Link::HOME, gtk_id, gtk, igtk)
}
pub(crate) fn igtk_record_on(
    link: Link,
    gtk_id: u8,
    gtk: &[u8],
    igtk: &[u8],
) -> Result<Vec<u8>, Error> {
    igtk_record_cipher_on(link, gtk_id, gtk, narf_wireless::rsn::CIPHER_CCMP_128, igtk)
}
/// `igtk_record_on` whose `key[0]` repeats a GTK of `group_cipher`. Only
/// the BIP-CMAC-128 IGTK is a hardware key (mt7921_set_key refuses the
/// other BIP suites, which mac80211 then runs in software).
pub(crate) fn igtk_record_cipher_on(
    link: Link,
    gtk_id: u8,
    gtk: &[u8],
    group_cipher: u8,
    igtk: &[u8],
) -> Result<Vec<u8>, Error> {
    let (mcu, len) = mcu_data_cipher(group_cipher).ok_or(Error::UnsupportedSecurity)?;
    if gtk_id > 3 || gtk.len() != len || igtk.len() != 16 {
        return Err(Error::UnsupportedSecurity);
    }
    let mut out = vec![0; 8];
    out[0] = link.bss();
    out[1] = link.bmc();
    out[2] = 1;
    out[4] = 1;
    out[5] = 0xe;
    let sec = tlv(&mut out, STA_REC_KEY_V2, 80);
    out[sec + 4] = 0; // SET_KEY
    out[sec + 5] = 2; // n_cipher
    out[sec + 8..sec + 12].copy_from_slice(&[mcu, 36, gtk_id, len as u8]);
    out[sec + 12..sec + 12 + len].copy_from_slice(gtk);
    out[sec + 44..sec + 48].copy_from_slice(&[MCU_CIPHER_BIP_CMAC_128, 36, 0, 16]);
    out[sec + 48..sec + 64].copy_from_slice(igtk);
    Ok(out)
}

pub fn key_record(wcid: u8, key_id: u8, key: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    key_record_on(Link::HOME, wcid, key_id, key)
}
/// Per-vif WTBL key: `wcid` is `link`'s peer (pairwise key zero) or its
/// BMC WCID (indexed GTKs).
pub(crate) fn key_record_on(
    link: Link,
    wcid: u8,
    key_id: u8,
    key: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    key_record_cipher_on(link, wcid, key_id, key, narf_wireless::rsn::CIPHER_CCMP_128)
}
/// `key_record_on` for a key of data `cipher` (CCMP-128/256, GCMP-128/256).
pub(crate) fn key_record_cipher_on(
    link: Link,
    wcid: u8,
    key_id: u8,
    key: Option<&[u8]>,
    cipher: u8,
) -> Result<Vec<u8>, Error> {
    let (mcu, len) = mcu_data_cipher(cipher).ok_or(Error::UnsupportedSecurity)?;
    let group = wcid == link.bmc();
    if !(group || wcid == link.peer())
        || key_id > 3
        || !group && key_id != 0
        || key.is_some_and(|key| key.len() != len)
    {
        return Err(Error::UnsupportedSecurity);
    }
    let mut out = vec![0; 8];
    out[0] = link.bss();
    out[1] = wcid;
    out[2] = 1;
    out[4] = 1;
    out[5] = if group { 0xe } else { link.omac() };
    let sec = tlv(&mut out, STA_REC_KEY_V2, if key.is_some() { 44 } else { 8 });
    // mt76_connac_mcu_sta_key_tlv copies enum set_key_cmd directly:
    // SET_KEY = 0, DISABLE_KEY = 1 (not an add/remove boolean).
    out[sec + 4] = u8::from(key.is_none());
    if let Some(key) = key {
        out[sec + 5] = 1;
        out[sec + 8..sec + 12].copy_from_slice(&[mcu, 36, key_id, len as u8]);
        out[sec + 12..sec + 12 + len].copy_from_slice(key);
    }
    Ok(out)
}

/// Update the active single legacy BSS from the negotiated scan identity.
pub fn bss_record(bss: &ScanBss, connected: bool) -> Result<Vec<u8>, Error> {
    bss_record_on(Link::HOME, bss, connected)
}
/// Linux `mt76_connac_mcu_uni_add_bss` for `link`'s vif: header
/// `bss_idx = mvif->idx`, `omac_idx`, `hw_bss_idx = idx`, `wmm_idx`, and
/// `bmc_tx_wlan_idx = sta_idx` = the vif's BMC WCID.
pub(crate) fn bss_record_on(link: Link, bss: &ScanBss, connected: bool) -> Result<Vec<u8>, Error> {
    let six = is_six_ghz(bss);
    if !unicast(bss.bssid)
        || if six {
            super::channel::rx_channel(super::channel::Band::Ghz6, bss.channel).is_none()
        } else {
            super::channel::band(bss.channel).is_none()
        }
        || bss.beacon_interval == 0
    {
        return Err(Error::InvalidBss);
    }
    let mut out = vec![0; 36];
    out[0] = link.bss();
    out[6..8].copy_from_slice(&32u16.to_le_bytes());
    out[8] = 1; // Keep the station BSS active when disconnected.
    out[9] = link.omac();
    out[10] = link.bss(); // hardware BSS (< EXT_BSSID_START)
    out[12..16].copy_from_slice(&0x10001u32.to_le_bytes());
    out[16] = u8::from(!connected);
    out[17] = link.wmm();
    out[18..24].copy_from_slice(&bss.bssid);
    out[24..26].copy_from_slice(&u16::from(link.bmc()).to_le_bytes());
    out[26..28].copy_from_slice(&bss.beacon_interval.to_le_bytes());
    if connected {
        out[28] = super::firmware_transport::beacon::Timing::from_ies(
            bss.beacon_interval,
            &bss.information_elements,
        )
        .dtim;
    }
    let five = six || super::channel::band(bss.channel) == Some(super::channel::Band::Ghz5);
    out[29] = if five { 1 } else { 6 }; // PHY_MODE_A / PHY_MODE_B | PHY_MODE_G.
    out[30..32].copy_from_slice(&u16::from(link.bmc()).to_le_bytes());
    out[32..34].copy_from_slice(&(if five { 8u16 } else { 3 }).to_le_bytes());
    if six {
        // mt76_connac_get_phy_mode is band-fixed on 6 GHz, and
        // mt76_connac_mcu_uni_add_bss sets phymode_ext = PHY_MODE_AX_6G.
        out[29] = super::six_ghz::PHY_MODE_6G;
        out[34] = super::six_ghz::PHY_MODE_AX_6G;
    }
    Ok(out)
}

/// UNI BSS info for `link`'s vif (MT7925/CONNAC3):
/// `mt7925_mcu_add_bss_info` → `mt7925_mcu_add_bss_info_sta`
/// (`MCU_UNI_CMD(BSS_INFO_UPDATE)`).
///
/// Same validation as [`bss_record_on`] (unicast BSSID, known band,
/// non-zero beacon interval) and the same field derivations
/// (PHY_MODE_A on 5/6 GHz, PHY_MODE_B | PHY_MODE_G on 2.4 GHz,
/// non-HT basic PHY 8 vs 3, `phymode_ext = PHY_MODE_AX_6G` on
/// 6 GHz). `sec`/`mld`/`he`/`rlm` are caller-supplied: the SEC
/// cipher byte is the vif's `CONNAC3_CIPHER_*` value, the RLM
/// channel comes from the negotiated operating width (slice 7 owns
/// width negotiation), and MBSSID defaults to (0, 0) — `ScanBss`
/// carries no MBSSID indicator/index. `slot_time` is the BSS slot
/// time in µs (9 short / 20 long; upstream `phy->slottime`).
/// `connected` maps to the builder's `enable` (RLM + MBSSID only
/// when enabling).
#[allow(clippy::too_many_arguments)]
pub(crate) fn bss_record_uni_on(
    link: Link,
    bss: &ScanBss,
    connected: bool,
    qos: bool,
    sec: crate::mt7925::mcu::UniBssSec,
    mld: crate::mt7925::mcu::UniBssMld,
    he: Option<crate::mt7925::mcu::UniBssHe>,
    rlm: Option<crate::mt7925::mcu::UniBssRlm>,
    slot_time: u16,
) -> Result<Vec<u8>, Error> {
    use crate::mt7925::mcu;
    let six = is_six_ghz(bss);
    if !unicast(bss.bssid)
        || if six {
            super::channel::rx_channel(super::channel::Band::Ghz6, bss.channel).is_none()
        } else {
            super::channel::band(bss.channel).is_none()
        }
        || bss.beacon_interval == 0
    {
        return Err(Error::InvalidBss);
    }
    let five = six || super::channel::band(bss.channel) == Some(super::channel::Band::Ghz5);
    let params = mcu::UniBssParams {
        bss_idx: link.bss(),
        enable: connected,
        conn_type: mcu::CONN_TYPE_INFRA_STA,
        omac_idx: link.omac(),
        hw_bss_idx: link.bss(),
        band_idx: super::regs::MT7925_BAND_AUTO,
        wmm_idx: link.wmm(),
        bssid: bss.bssid,
        bmc_tx_wlan_idx: u16::from(link.bmc()),
        bcn_interval: bss.beacon_interval,
        dtim_period: if connected {
            super::firmware_transport::beacon::Timing::from_ies(
                bss.beacon_interval,
                &bss.information_elements,
            )
            .dtim
        } else {
            0
        },
        phymode: if five { 1 } else { 6 },
        // mt7925_mcu_add_bss_info_sta receives separate WCIDs for the
        // interface's broadcast traffic and its unicast AP peer.
        sta_idx: u16::from(link.peer()),
        nonht_basic_phy: if five { 8 } else { 3 },
        phymode_ext: if six {
            super::six_ghz::PHY_MODE_AX_6G
        } else {
            0
        },
        link_idx: link.bss(),
        sec,
        basic_rate: if five {
            mcu::BSS_BASIC_RATE_5G
        } else {
            mcu::BSS_BASIC_RATE_2G
        },
        short_preamble: !five,
        fixed_rate_idx: if five {
            LegacyRate::SIX_MBPS
        } else {
            LegacyRate::ONE_MBPS
        }
        .table_index(),
        qos,
        mld,
        slot_time,
        he,
        rlm,
        mbssid: connected.then_some((0, 0)),
    };
    Ok(mcu::build_uni_bss_info_sta_req(&params))
}

/// Linux mt76_connac_mcu_uni_add_bss appends UNI_BSS_INFO_QBSS to
/// BASIC. Set and retire BSS QoS explicitly, independently of peer WTBL.
pub(crate) fn bss_record_qos(bss: &ScanBss, connected: bool, qos: bool) -> Result<Vec<u8>, Error> {
    bss_record_qos_on(Link::HOME, bss, connected, qos)
}
pub(crate) fn bss_record_qos_on(
    link: Link,
    bss: &ScanBss,
    connected: bool,
    qos: bool,
) -> Result<Vec<u8>, Error> {
    let mut out = bss_record_on(link, bss, connected)?;
    let qbss = tlv(&mut out, 15, 8);
    out[qbss + 4] = u8::from(connected && qos);
    Ok(out)
}
pub(crate) fn bss_record_ht20(bss: &ScanBss, qos: bool, ht: bool) -> Result<Vec<u8>, Error> {
    bss_record_ht20_on(Link::HOME, bss, qos, ht)
}
pub(crate) fn bss_record_ht20_on(
    link: Link,
    bss: &ScanBss,
    qos: bool,
    ht: bool,
) -> Result<Vec<u8>, Error> {
    let mut out = bss_record_qos_on(link, bss, true, qos)?;
    if ht && !is_six_ghz(bss) {
        out[29] |= if bss.channel > 14 { 1 << 4 } else { 1 << 3 };
    }
    Ok(out)
}

/// A complete occupied station channel authorized by the installed host policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxPermission {
    pub country: [u8; 2],
    pub power_dbm: i8,
    channel: u8,
    secondary: Option<u8>,
    center80: Option<u8>,
    center160: Option<u8>,
    // A currently permitted80-MHz channel in this band, required for VHT
    // even when the selected operation is20/40 (mac80211/vht.c).
    vht80_channel: Option<u8>,
    /// The primary channel's regulatory WMM rule (cfg80211 `freq_reg_info`
    /// at the chandef's `chan->center_freq`, `rrule->has_wmm`).
    wmm_rule: Option<narf_wireless::reg::WmmRule>,
    /// A 6 GHz grant: `channel` is then a 6 GHz channel number.
    pub(crate) six: Option<SixGrant>,
    /// Granted on a radar (DFS) or NO_IR channel only because this scan
    /// received the target BSS's own Beacon: the station follows an AP that
    /// already operates there, as cfg80211/mac80211 let a client do (only
    /// IEEE80211_CHAN_DISABLED refuses a station chandef). The policy is
    /// re-checked with the same relaxation (`current`). Nothing here permits
    /// probing: scans keep these channels passive.
    heard_ap: bool,
}

/// The regulatory flags a station that heard its AP's Beacon may operate
/// under. INDOOR_ONLY, power, bandwidth and 6 GHz client rules still hold.
fn follows_heard_ap(flags: narf_wireless::reg::RegFlags) -> narf_wireless::reg::RegFlags {
    use narf_wireless::reg::RegFlags;
    flags.difference(RegFlags::DFS | RegFlags::NO_IR)
}

/// A Channel Switch Announcement (37) or Extended CSA (60) from the AP
/// (mac80211 `ieee80211_parse_ch_switch_ie`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChannelSwitch {
    /// Channel Switch Mode 1: no transmission until the switch.
    pub block_tx: bool,
    pub channel: u8,
    /// Target Beacon Transmission Times until the switch (0: any time).
    pub count: u8,
    /// The ECSA's operating class, when the AP sent one this owner reads.
    pub operating_class: Option<u8>,
    /// The Secondary Channel Offset element (62): 1 above, 3 below.
    pub secondary_offset: Option<u8>,
    /// The Wide Bandwidth Channel Switch subelement (194) of the Channel
    /// Switch Wrapper (196): new channel width, CCFS0, CCFS1.
    pub wide: Option<[u8; 3]>,
}

/// The CSA or ECSA among `ies`, with the width elements that accompany it
/// (mac80211 `ieee80211_parse_ch_switch_ie`): an ECSA whose operating
/// class names a band is preferred over the CSA. Only complete elements
/// before a truncation count.
pub(crate) fn channel_switch(ies: &[u8]) -> Option<ChannelSwitch> {
    let (mut csa, mut ecsa, mut secondary_offset, mut wide) = (None, None, None, None);
    let mut rest = ies;
    while let [id, len, tail @ ..] = rest {
        let Some(body) = tail.get(..usize::from(*len)) else {
            break;
        };
        match (*id, body) {
            (37, &[mode, channel, count]) if csa.is_none() => {
                csa = Some((mode, None, channel, count))
            }
            (60, &[mode, class, channel, count]) if ecsa.is_none() => {
                ecsa = Some((mode, Some(class), channel, count));
            }
            (62, &[offset]) if secondary_offset.is_none() => secondary_offset = Some(offset),
            (196, wrapper) if wide.is_none() => wide = wide_bandwidth_switch(wrapper),
            _ => {}
        }
        rest = &tail[body.len()..];
    }
    let (mode, operating_class, channel, count) = ecsa
        .filter(|&(_, class, _, _)| class.and_then(super::csa::class_band).is_some())
        .or(csa)?;
    (channel != 0).then_some(ChannelSwitch {
        block_tx: mode == 1,
        channel,
        count,
        operating_class,
        secondary_offset,
        wide,
    })
}

/// The Wide Bandwidth Channel Switch subelement of a Channel Switch Wrapper.
fn wide_bandwidth_switch(mut subelements: &[u8]) -> Option<[u8; 3]> {
    while let [id, len, tail @ ..] = subelements {
        let body = tail.get(..usize::from(*len))?;
        if *id == 194 {
            return body.get(..3)?.try_into().ok();
        }
        subelements = &tail[body.len()..];
    }
    None
}

/// True for a BSS carrying the explicit 6 GHz band identity.
pub(crate) fn is_six_ghz(bss: &ScanBss) -> bool {
    bss.band == Some(narf_wireless::association::channel::Band::Ghz6)
}

/// The occupied 6 GHz channel of a station grant, its AP's regulatory
/// power type and the rule covering the primary (kept as plain fields so
/// the grant stays `Copy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SixGrant {
    pub center: u8,
    pub width: u8,
    pub power: narf_wireless::reg::PowerType6Ghz,
    rule: [u32; 4],
    rule_power: i8,
}
impl SixGrant {
    pub(crate) fn rule(self) -> narf_wireless::reg::RegRule {
        narf_wireless::reg::RegRule {
            freq_start_mhz: self.rule[0],
            freq_end_mhz: self.rule[1],
            max_bandwidth_mhz: self.rule[2],
            max_power_dbm: self.rule_power,
            flags: narf_wireless::reg::RegFlags::from_bits_retain(self.rule[3]),
            dfs_cac_ms: 0,
        }
    }
    /// The plan this grant was derived from (same channel and power type).
    pub(crate) fn matches(self, plan: &narf_wireless::association::six_ghz::SixGhzPlan) -> bool {
        let channel = plan.channel();
        six_width(channel.width) == Some(self.width)
            && channel.center == self.center
            && !channel.discontiguous
            && plan.power_type() == self.power
    }
}
fn six_width(width: narf_wireless::association::six_ghz::SixGhzWidth) -> Option<u8> {
    use narf_wireless::association::six_ghz::SixGhzWidth;
    Some(match width {
        SixGhzWidth::Twenty => super::cmd::CH_BW_20,
        SixGhzWidth::Forty => super::cmd::CH_BW_40,
        SixGhzWidth::Eighty => super::cmd::CH_BW_80,
        SixGhzWidth::OneSixty => super::cmd::CH_BW_160,
        // CONNAC2 has no EHT/320 MHz (CMD_CBW_320MHZ is CONNAC3).
        SixGhzWidth::ThreeTwenty => return None,
    })
}

impl TxPermission {
    pub fn from_domain(domain: &narf_wireless::reg::RegulatoryDomain, channel: u8) -> Option<Self> {
        Self::occupied(domain, channel, None, None, None)
    }
    /// `domain` as a station that heard its AP's Beacon may use it.
    fn heard_ap_domain(
        domain: &narf_wireless::reg::RegulatoryDomain,
    ) -> narf_wireless::reg::RegulatoryDomain {
        let mut relaxed = domain.clone();
        for rule in &mut relaxed.rules {
            rule.flags = follows_heard_ap(rule.flags);
        }
        relaxed
    }
    /// [`from_domain`](Self::from_domain) for a 2.4/5 GHz BSS whose Beacon
    /// this scan received: a radar or NO_IR channel the AP operates on is
    /// granted to the station joining it (cfg80211 `cfg80211_chandef_usable`
    /// with only IEEE80211_CHAN_DISABLED prohibited for a client).
    pub(crate) fn from_heard_ap(
        domain: &narf_wireless::reg::RegulatoryDomain,
        channel: u8,
    ) -> Option<Self> {
        Self::from_domain(domain, channel).or_else(|| {
            let mut grant = Self::from_domain(&Self::heard_ap_domain(domain), channel)?;
            grant.heard_ap = true;
            Some(grant)
        })
    }
    /// [`from_ap`](Self::from_ap), relaxed to a radar/NO_IR channel only
    /// when `heard` (this scan received the BSS's Beacon). 6 GHz grants are
    /// never relaxed.
    pub(crate) fn from_ap_heard(
        domain: &narf_wireless::reg::RegulatoryDomain,
        info: super::firmware_transport::RadioInfo,
        bss: &ScanBss,
        heard: bool,
    ) -> Option<Self> {
        Self::from_ap(domain, info, bss).or_else(|| {
            if !heard || is_six_ghz(bss) {
                return None;
            }
            let mut grant = Self::from_ap(&Self::heard_ap_domain(domain), info, bss)?;
            grant.heard_ap = true;
            Some(grant)
        })
    }
    /// Granted on a radar/NO_IR channel because the AP's Beacon was heard.
    pub(crate) fn follows_heard_ap(self) -> bool {
        self.heard_ap
    }
    /// The grant of exactly `def` under `domain`.
    pub(crate) fn from_chandef(
        domain: &narf_wireless::reg::RegulatoryDomain,
        def: super::csa::Chandef,
    ) -> Option<Self> {
        match def.width {
            super::cmd::CH_BW_20 => Self::from_domain(domain, def.primary),
            super::cmd::CH_BW_40 => Self::from_domain40(domain, def.primary, def.secondary()?),
            super::cmd::CH_BW_80 => Self::from_domain80(domain, def.primary, def.center),
            super::cmd::CH_BW_160 => Self::from_domain160(domain, def.primary, def.center),
            _ => None,
        }
    }
    /// The grant of a station following its associated AP to `def` (a
    /// channel switch, or a width change in its Beacons): as for a heard
    /// AP, a radar/NO_IR channel the AP operates on is allowed. A `vht`
    /// connection keeps a permitted 80 MHz block as its VHT evidence, as
    /// [`from_ap`](Self::from_ap) records it.
    pub(crate) fn following_ap(
        domain: &narf_wireless::reg::RegulatoryDomain,
        def: super::csa::Chandef,
        vht: bool,
    ) -> Option<Self> {
        let relaxed = Self::heard_ap_domain(domain);
        let (mut grant, used) = match Self::from_chandef(domain, def) {
            Some(grant) => (grant, domain),
            None => {
                let mut grant = Self::from_chandef(&relaxed, def)?;
                grant.heard_ap = true;
                (grant, &relaxed)
            }
        };
        if vht && grant.vht80_channel.is_none() {
            grant.vht80_channel = [36, 52, 100, 116, 132, 149, 165]
                .into_iter()
                .find(|&primary| Self::from_domain80(used, primary, primary + 6).is_some());
        }
        Some(grant)
    }
    /// This grant's occupied channel (2.4/5 GHz).
    pub(crate) fn chandef(self) -> super::csa::Chandef {
        super::csa::Chandef {
            primary: self.channel,
            width: self.native_width(),
            center: self.center_channel(),
        }
    }
    /// The same operating channel, width and band as `other` (power,
    /// country and WMM rule may differ).
    pub(crate) fn same_operation(self, other: Self) -> bool {
        self.channel == other.channel
            && self.secondary == other.secondary
            && self.center80 == other.center80
            && self.center160 == other.center160
            && self.six.map(|six| (six.center, six.width))
                == other.six.map(|six| (six.center, six.width))
    }
    pub(crate) fn from_domain40(
        domain: &narf_wireless::reg::RegulatoryDomain,
        channel: u8,
        secondary: u8,
    ) -> Option<Self> {
        let band = super::channel::band(channel)?;
        if super::channel::band(secondary)? != band || channel.abs_diff(secondary) != 4 {
            return None;
        }
        if band == super::channel::Band::Ghz5
            && !super::channel::CHANNELS_5GHZ
                .chunks_exact(2)
                .any(|pair| pair.contains(&channel) && pair.contains(&secondary))
        {
            return None;
        }
        Self::occupied(domain, channel, Some(secondary), None, None)
    }
    pub(crate) fn from_domain80(
        domain: &narf_wireless::reg::RegulatoryDomain,
        primary: u8,
        center: u8,
    ) -> Option<Self> {
        let channels = super::channel::block80(primary, center)?;
        let index = channels.iter().position(|&ch| ch == primary)?;
        let mut grant = Self::occupied(
            domain,
            primary,
            Some(channels[index ^ 1]),
            Some(center),
            None,
        )?;
        grant.vht80_channel = Some(channels[0]);
        Some(grant)
    }
    pub(crate) fn from_domain160(
        domain: &narf_wireless::reg::RegulatoryDomain,
        primary: u8,
        center: u8,
    ) -> Option<Self> {
        let channels = super::channel::block160(primary, center)?;
        let index = channels.iter().position(|&channel| channel == primary)?;
        let mut grant = Self::occupied(
            domain,
            primary,
            Some(channels[index ^ 1]),
            None,
            Some(center),
        )?;
        grant.vht80_channel = Some(channels[0]);
        Some(grant)
    }
    pub(crate) fn from_ap(
        domain: &narf_wireless::reg::RegulatoryDomain,
        info: super::firmware_transport::RadioInfo,
        bss: &ScanBss,
    ) -> Option<Self> {
        if is_six_ghz(bss) {
            return Self::from_six_ghz(domain, info, bss);
        }
        if super::vht::qualified(info)
            && bss.channel > 14
            && matches!(
                wmm::Parameters::parse(&bss.information_elements),
                Ok(Some(_))
            )
        {
            let mode = if bss.capability & 16 != 0 {
                SecurityMode::Wpa2Psk
            } else {
                SecurityMode::Open
            };
            for local in [super::vht::local(info), super::vht::local80(info)]
                .into_iter()
                .flatten()
            {
                if let Ok(plan) = ManagementPlan::prepare_with_phy(
                    bss,
                    info.capabilities.mac,
                    &bss.ssid,
                    mode,
                    local,
                ) {
                    if let Some(offer) = plan.offered_phy().filter(|p| p.vht().is_some()) {
                        use narf_wireless::association::phy::Width;
                        let permission = match offer.width() {
                            Width::Eighty => {
                                Self::from_domain80(domain, bss.channel, offer.center_channel())
                            }
                            Width::OneSixty => {
                                Self::from_domain160(domain, bss.channel, offer.center_channel())
                            }
                            Width::Forty => offer
                                .ht()
                                .operation()
                                .secondary()
                                .and_then(|ch| Self::from_domain40(domain, bss.channel, ch)),
                            Width::Twenty => Self::from_domain(domain, bss.channel),
                        };
                        if let Some(mut permission) = permission {
                            if let Some(primary) = [36, 52, 100, 116, 132, 149, 165]
                                .into_iter()
                                .find(|&primary| {
                                    let center = primary + 6;
                                    Self::from_domain80(domain, primary, center).is_some()
                                })
                            {
                                permission.vht80_channel = Some(primary);
                                return Some(permission);
                            }
                        }
                    }
                }
            }
        }
        if info.capabilities.phy.ht
            && matches!(
                wmm::Parameters::parse(&bss.information_elements),
                Ok(Some(_))
            )
        {
            if let Some(permission) = super::ht20::Profile::prepare(info, bss)
                .ok()
                .and_then(|p| p.secondary(bss.channel))
                .and_then(|secondary| Self::from_domain40(domain, bss.channel, secondary))
            {
                return Some(permission);
            }
        }
        Self::from_domain(domain, bss.channel)
    }
    /// A 6 GHz grant: the shared `six_ghz::plan` (mac80211
    /// `ieee80211_determine_chan_mode` for `NL80211_BAND_6GHZ`) selects the
    /// channel, width and power type from the station's 6 GHz profile and
    /// the rule covering the primary; this owner then requires every
    /// overlapping rule to admit the whole occupied span at that power type.
    pub(crate) fn from_six_ghz(
        domain: &narf_wireless::reg::RegulatoryDomain,
        info: super::firmware_transport::RadioInfo,
        bss: &ScanBss,
    ) -> Option<Self> {
        let primary = super::channel::frequency_in(super::channel::Band::Ghz6, bss.channel)?;
        let local = super::six_ghz::local(info, domain, primary).ok()?;
        let plan = narf_wireless::association::six_ghz::plan(
            &bss.information_elements,
            bss.channel,
            &local,
        )
        .ok()?;
        Self::six_ghz_channel(domain, plan.channel(), plan.power_type())
    }
    pub(crate) fn six_ghz_channel(
        domain: &narf_wireless::reg::RegulatoryDomain,
        channel: &narf_wireless::association::six_ghz::SixGhzOperatingChannel,
        power: narf_wireless::reg::PowerType6Ghz,
    ) -> Option<Self> {
        use narf_wireless::reg::{PowerType6Ghz, RegFlags};
        if !domain.country_code.iter().all(u8::is_ascii_uppercase) || channel.discontiguous {
            return None;
        }
        let width = six_width(channel.width)?;
        let mhz = channel.width.mhz();
        let (center, half) = (channel.center_mhz, mhz / 2);
        let overlaps = |rule: &&narf_wireless::reg::RegRule| {
            rule.freq_start_mhz < center + half && center - half < rule.freq_end_mhz
        };
        // The client-power flags are what `allows_6ghz_client` evaluates.
        // A client of an LPI AP operates indoors under that AP's control,
        // so an indoor-only rule constrains it only for SP/VLP. AUTO_BW
        // and NO_160MHZ only shape the usable bandwidth (cfg80211
        // `reg_get_max_bandwidth`), enforced by `allows_bandwidth` below:
        // wireless-regdb's KR/GT/VN 6 GHz rules carry AUTO-BW, and reading
        // it as a restriction refused every grant under them.
        let mut tolerated = RegFlags::NO_P2P
            | RegFlags::WMM_ETSI
            | RegFlags::AUTO_BW
            | RegFlags::NO_160MHZ
            | RegFlags::NO_6GHZ_VLP_CLIENT
            | RegFlags::NO_6GHZ_AFC_CLIENT;
        if power == PowerType6Ghz::Lpi {
            tolerated |= RegFlags::INDOOR_ONLY;
        }
        if domain.rules.iter().filter(overlaps).any(|rule| {
            rule.flags.bits() & !tolerated.bits() != 0 || !rule.allows_6ghz_client(power)
        }) {
            return None;
        }
        // The whole span must be covered and every overlapping rule must
        // allow the width, so a channel crosses a rule boundary only
        // through AUTO_BW on both sides (KR 5925-6425 / 6425-7125).
        // Judged through the shared 6 GHz span admission (#4073):
        // AUTO_BW/NO_160MHZ span test, NO_6GHZ_AFC/VLP_CLIENT on every
        // constituent rule, and the binding EIRP cap. Standard power
        // here is the AP's power type: its AFC authorization is the
        // AP's (evidenced by the SP BSS/TPE the plan admitted), while
        // this client admission still refuses NO_6GHZ_AFC_CLIENT spans.
        // No PSD is passed: regdb carries none, and the AP TPE PSD cap
        // is applied by the TPE owner, so the flat rule cap binds.
        let cap_centidbm = domain.admit_6ghz_span(
            center - half,
            center + half,
            mhz,
            power,
            power == PowerType6Ghz::Sp,
            None,
        )?;
        let power_dbm = i8::try_from(cap_centidbm.div_euclid(100)).ok()?;
        if !(-64..=63).contains(&power_dbm) {
            return None;
        }
        let rule = domain.rule_for(channel.primary_mhz)?;
        Some(Self {
            country: domain.country_code,
            power_dbm,
            channel: channel.primary,
            secondary: None,
            center80: None,
            center160: None,
            vht80_channel: None,
            wmm_rule: domain.wmm_rule_for(channel.primary_mhz),
            six: Some(SixGrant {
                center: channel.center,
                width,
                power,
                rule: [
                    rule.freq_start_mhz,
                    rule.freq_end_mhz,
                    rule.max_bandwidth_mhz,
                    rule.flags.bits(),
                ],
                rule_power: rule.max_power_dbm,
            }),
            heard_ap: false,
        })
    }
    /// The occupied 6 GHz channel of a 6 GHz grant.
    fn six_ghz_occupied(
        self,
    ) -> Option<narf_wireless::association::six_ghz::SixGhzOperatingChannel> {
        use narf_wireless::association::{channel, six_ghz::SixGhzWidth};
        let six = self.six?;
        let width = match six.width {
            0 => SixGhzWidth::Twenty,
            1 => SixGhzWidth::Forty,
            2 => SixGhzWidth::Eighty,
            3 => SixGhzWidth::OneSixty,
            _ => return None,
        };
        Some(
            narf_wireless::association::six_ghz::SixGhzOperatingChannel {
                primary: self.channel,
                primary_mhz: channel::frequency_in(channel::Band::Ghz6, self.channel)?,
                width,
                discontiguous: false,
                center: six.center,
                center_mhz: channel::frequency_in(channel::Band::Ghz6, six.center)?,
                center2: None,
                center2_mhz: None,
            },
        )
    }
    /// The band this grant authorizes.
    pub(crate) fn band(self) -> Option<super::channel::Band> {
        if self.six.is_some() {
            Some(super::channel::Band::Ghz6)
        } else {
            super::channel::band(self.channel)
        }
    }
    fn occupied(
        domain: &narf_wireless::reg::RegulatoryDomain,
        channel: u8,
        secondary: Option<u8>,
        center80: Option<u8>,
        center160: Option<u8>,
    ) -> Option<Self> {
        use narf_wireless::reg::RegFlags;
        if domain.country_code != *b"00" && !domain.country_code.iter().all(u8::is_ascii_uppercase)
        {
            return None;
        }
        let primary = super::channel::frequency(channel)?;
        let center = if let Some(center) = center160 {
            if center80.is_some() {
                return None;
            }
            let channels = super::channel::block160(channel, center)?;
            let index = channels.iter().position(|&ch| ch == channel)?;
            if secondary != Some(channels[index ^ 1]) {
                return None;
            }
            5000 + 5 * u32::from(center)
        } else if let Some(center) = center80 {
            let channels = super::channel::block80(channel, center)?;
            let index = channels.iter().position(|&ch| ch == channel)?;
            if secondary != Some(channels[index ^ 1]) {
                return None;
            }
            5000 + 5 * u32::from(center)
        } else {
            secondary.map_or(Some(primary), |ch| {
                Some((primary + super::channel::frequency(ch)?) / 2)
            })?
        };
        let width = if center160.is_some() {
            160
        } else if center80.is_some() {
            80
        } else if secondary.is_some() {
            40
        } else {
            20
        };
        let half = width / 2;
        let overlaps = |rule: &&narf_wireless::reg::RegRule| {
            rule.freq_start_mhz < center + half && center - half < rule.freq_end_mhz
        };
        // A permissive wide rule cannot erase a restrictive overlapping rule.
        if domain.rules.iter().filter(overlaps).any(|rule| {
            // WMM_ETSI is a constraint this owner applies to EDCA
            // (`wmm_rule`), not a transmit prohibition. AUTO_BW and
            // NO_160MHZ only shape the usable bandwidth (cfg80211
            // `reg_get_max_bandwidth`), enforced by `allows_bandwidth`
            // below: a channel crosses a rule boundary only through
            // AUTO_BW on both sides, and NO_160MHZ closes 160 MHz alone.
            // Neither forbids transmitting: every U-NII-1 and U-NII-3 rule
            // of the US domain carries AUTO-BW.
            let shaping =
                RegFlags::NO_P2P | RegFlags::WMM_ETSI | RegFlags::AUTO_BW | RegFlags::NO_160MHZ;
            rule.flags.bits() & !shaping.bits() != 0
        }) {
            return None;
        }
        if !domain.allows_bandwidth(center - half, center + half, width) {
            return None;
        }
        let power_dbm = domain
            .rules
            .iter()
            .filter(overlaps)
            .map(|rule| rule.max_power_dbm)
            .min()?;
        // The original single-path signed half-dBm ceiling must fit. Native
        // two-path publication additionally reserves its headroom below.
        if !(-64..=63).contains(&power_dbm) {
            return None;
        }
        Some(Self {
            country: domain.country_code,
            power_dbm,
            channel,
            secondary,
            center80,
            center160,
            vht80_channel: None,
            wmm_rule: domain.wmm_rule_for(primary),
            six: None,
            heard_ap: false,
        })
    }

    /// The regulatory WMM rule for the station's primary channel.
    pub(crate) fn wmm_rule(self) -> Option<narf_wireless::reg::WmmRule> {
        self.wmm_rule
    }

    pub fn permits(self, channel: u8) -> bool {
        self.channel == channel
    }
    /// The grant authorizes this BSS's channel in this BSS's band.
    pub(crate) fn permits_bss(self, bss: &ScanBss) -> bool {
        self.channel == bss.channel && self.six.is_some() == is_six_ghz(bss)
    }

    pub(crate) fn current(self, domain: &narf_wireless::reg::RegulatoryDomain) -> bool {
        if let Some(six) = self.six {
            return self.six_ghz_occupied().is_some_and(|channel| {
                Self::six_ghz_channel(domain, &channel, six.power).is_some_and(|now| {
                    now.country == self.country && now.power_dbm >= self.power_dbm
                })
            });
        }
        // A grant that followed a heard AP onto a radar/NO_IR channel stays
        // current under the same relaxation; a rule that disappears, shrinks
        // or loses power still revokes it.
        let relaxed;
        let domain = if self.heard_ap {
            relaxed = Self::heard_ap_domain(domain);
            &relaxed
        } else {
            domain
        };
        self.vht80_channel
            .is_none_or(|primary| Self::from_domain80(domain, primary, primary + 6).is_some())
            && Self::occupied(
                domain,
                self.channel,
                self.secondary,
                self.center80,
                self.center160,
            )
            .is_some_and(|now| now.country == self.country && now.power_dbm >= self.power_dbm)
    }

    pub fn rate_limits(self) -> Vec<u8> {
        // Linux mt76_connac_tx_power_limit_tlv (44 bytes), followed by one
        // channel + 161 signed half-dBm rate limits. Firmware's calibration
        // and CLC limits still constrain this additional host ceiling.
        let channels = self.channels();
        let count = channels.len();
        let mut bytes = vec![0; 44 + 162 * count];
        bytes[4..7].copy_from_slice(&[
            count as u8,
            self.band().map_or(0, |band| band.scan_tag()),
            1,
        ]); // n_chan, band, last_msg
        bytes[8..10].copy_from_slice(&self.country);
        for (index, ch) in channels.into_iter().enumerate() {
            bytes[44 + 162 * index] = ch;
            bytes[45 + 162 * index..44 + 162 * (index + 1)]
                .fill(self.power_dbm.saturating_mul(2) as u8);
        }
        bytes
    }
    /// Additional conservative host headroom for the actual NIC's maximum
    /// transmit-path count. mt76_tx_power_path_delta(2) is six half-dBm units.
    /// Keep it across single-stream peers, rejoin and scan so an earlier native
    /// two-path configuration can never observe a temporarily raised ceiling.
    /// This is not a measured gain or a replacement for EFUSE/firmware CLC.
    pub(super) fn rate_ceiling_for_paths(self, paths: u8) -> Option<i8> {
        let delta = match paths {
            1 => 0,
            2 => 6,
            _ => return None,
        };
        i8::try_from(i16::from(self.power_dbm) * 2 - delta).ok()
    }
    pub(crate) fn rate_limits_for_paths(self, paths: u8) -> Option<Vec<u8>> {
        let limit = self.rate_ceiling_for_paths(paths)?;
        let mut bytes = self.rate_limits();
        for row in bytes[44..].chunks_exact_mut(162) {
            row[1..].fill(limit as u8);
        }
        Some(bytes)
    }
    pub(crate) fn secondary_channel(self) -> Option<u8> {
        self.secondary
    }
    pub(crate) fn channels(self) -> Vec<u8> {
        if let Some(six) = self.six {
            // 20 MHz constituents of the 6 GHz span (spacing 4 numbers).
            let count = 1u8 << six.width;
            let first = six.center + 2 - 2 * count;
            return (0..count).map(|index| first + 4 * index).collect();
        }
        if let Some(center) = self.center160 {
            return super::channel::block160(self.channel, center)
                .unwrap()
                .to_vec();
        }
        if let Some(center) = self.center80 {
            // Geometry was checked before this grant was constructed.
            return super::channel::block80(self.channel, center)
                .unwrap()
                .to_vec();
        }
        let mut channels = vec![self.channel];
        if let Some(secondary) = self.secondary {
            channels.push(secondary);
        }
        channels
    }
    pub(crate) fn center_channel(self) -> u8 {
        if let Some(six) = self.six {
            return six.center;
        }
        if let Some(center) = self.center160 {
            return center;
        }
        if let Some(center) = self.center80 {
            return center;
        }
        self.secondary.map_or(self.channel, |secondary| {
            ((u16::from(self.channel) + u16::from(secondary)) / 2) as u8
        })
    }
    pub(crate) fn native_width(self) -> u8 {
        if let Some(six) = self.six {
            return six.width;
        }
        if self.center160.is_some() {
            super::cmd::CH_BW_160
        } else if self.center80.is_some() {
            super::cmd::CH_BW_80
        } else if self.secondary.is_some() {
            super::cmd::CH_BW_40
        } else {
            super::cmd::CH_BW_20
        }
    }
    pub(crate) fn domain_width(self) -> u8 {
        match self.native_width() {
            3 => 3,
            2 => 2,
            1 => 0,
            _ => 1,
        }
    }
    pub(crate) fn vht_available(self) -> bool {
        self.vht80_channel.is_some()
    }
    /// A response may shrink an existing occupied grant; never gain a new
    /// constituent or a higher power ceiling from AP facts.
    pub(crate) fn narrow(self, width: u8, center: u8) -> Option<Self> {
        if self.six.is_some() {
            // The 6 GHz channel is fixed by the plan before authentication.
            return (width == self.native_width() && center == self.center_channel())
                .then_some(self);
        }
        let mut next = self;
        next.center80 = None;
        next.center160 = None;
        next.secondary = match width {
            0 if center == self.channel => None,
            1 => Some(if center > self.channel {
                self.channel.checked_add(4)?
            } else {
                self.channel.checked_sub(4)?
            }),
            2 if self.center80 == Some(center) || self.center160.is_some() => {
                let channels = super::channel::block80(self.channel, center)?;
                let index = channels
                    .iter()
                    .position(|&channel| channel == self.channel)?;
                next.center80 = Some(center);
                Some(channels[index ^ 1])
            }
            3 if self.center160 == Some(center) => {
                next.center160 = Some(center);
                self.secondary
            }
            _ => return None,
        };
        (next.center_channel() == center
            && next
                .channels()
                .iter()
                .all(|ch| self.channels().contains(ch)))
        .then_some(next)
    }
}

/// Disconnect station record: CONN_STATE_DISCONNECT for WCID 1.
pub fn disconnect_record(peer: [u8; 6]) -> Vec<u8> {
    disconnect_record_on(Link::HOME, peer)
}
pub(crate) fn disconnect_record_on(link: Link, peer: [u8; 6]) -> Vec<u8> {
    let mut out = vec![0u8; 8];
    out[0] = link.bss();
    out[1] = link.peer();
    out[2] = 2; // Two TLVs: basic + state
    out[4] = 1; // peer WCID (1 for HOME)
    out[5] = link.omac();
    let basic = tlv(&mut out, 0, 20);
    out[basic + 4..basic + 8].copy_from_slice(&0x10002u32.to_le_bytes());
    out[basic + 8] = 0;
    out[basic + 12..basic + 18].copy_from_slice(&peer);
    out[basic + 18..basic + 20].copy_from_slice(&1u16.to_le_bytes());
    let wtbl = tlv(&mut out, 13, 12);
    out[wtbl + 4..wtbl + 6].copy_from_slice(&[link.peer(), 1]); // RESET_AND_SET, no nested TLVs.
    out
}

pub fn group_disconnect_record() -> Vec<u8> {
    group_disconnect_record_on(Link::HOME)
}
pub(crate) fn group_disconnect_record_on(link: Link) -> Vec<u8> {
    let mut out = vec![0; 8];
    out[0] = link.bss();
    out[1] = link.bmc();
    out[2] = 1;
    out[4] = 1;
    out[5] = 0xe;
    let wtbl = tlv(&mut out, 13, 12);
    out[wtbl + 4..wtbl + 6].copy_from_slice(&[link.bmc(), 1]);
    out
}

#[cfg(any(test, feature = "builtin"))]
#[path = "association_tests.rs"]
mod tests;
