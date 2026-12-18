// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Checked legacy station management plan, shared by SoftMAC drivers.
//! Extracted from MT76 association; no firmware command/rate index, PMK,
//! regulatory authority, key installation or controlled-port state is stored.
use crate::rsn::{self, RsnIe, Suite};
use alloc::{boxed::Box, vec, vec::Vec};
#[path = "association/channel.rs"]
pub mod channel;
#[path = "association/eht.rs"]
pub mod eht;
#[path = "association/he.rs"]
pub mod he;
#[path = "association/mlo.rs"]
pub mod mlo;
#[path = "association/phy.rs"]
pub mod phy;
#[path = "association/sae_join.rs"]
mod sae_join;
#[path = "association/six_ghz.rs"]
pub mod six_ghz;
#[path = "association/uhr.rs"]
pub mod uhr;
pub use sae_join::{SaeJoin, SaePwe, SaeStep};

/// One validated beacon/probe response, retaining original IEs for the SME.
#[derive(Clone, Debug)]
pub struct Bss {
    pub bssid: [u8; 6],
    pub ssid: Vec<u8>,
    pub channel: u8,
    /// The band `channel` is numbered in. `None` is the 2.4/5 GHz legacy
    /// numbering (`channel::band(channel)`); 6 GHz channel numbers collide
    /// with 2.4/5 GHz ones and must say `Some(Band::Ghz6)`.
    pub band: Option<channel::Band>,
    pub signal_dbm: Option<i8>,
    pub capability: u16,
    pub beacon_interval: u16,
    pub information_elements: Vec<u8>,
}
impl Bss {
    /// The band of `channel`: the explicit `band`, else the 2.4/5 GHz
    /// legacy numbering. `None` for an unknown channel.
    pub fn band(&self) -> Option<channel::Band> {
        self.band.or_else(|| channel::band(self.channel))
    }
    /// Centre frequency of the primary channel in MHz (cfg80211
    /// `ieee80211_channel_to_freq_khz`).
    pub fn frequency_mhz(&self) -> Option<u32> {
        channel::frequency_in(self.band()?, self.channel)
    }
}
/// Decoded raw beacon/probe facts. These carry no channel, transmit, key or
/// association authority; the driver supplies its immutable receive channel.
#[derive(Clone, Debug)]
pub struct ObservedBss {
    pub bss: Bss,
    pub ap_rsne: Option<Vec<u8>>,
    pub ap_rsnxe: Option<Vec<u8>>,
    pub rates: u16,
    pub basic_rates: u16,
}
const RATES: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];

/// Negotiated mode without retaining a PMK in a management-frame plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityMode {
    Open,
    Wpa2Psk,
    /// WPA3-Personal: SAE authentication (AKM 8, or AKM 24 under H2E),
    /// CCMP-128 and PMF required. `pwe` is wpa_supplicant's `sae_pwe`
    /// policy; the plan resolves the actual PWE method and AKM from the
    /// AP's RSNE/RSNXE and SAE-H2E membership selector.
    Wpa3Sae {
        pwe: SaePwe,
    },
    /// The supplicant runs in userspace (`SecurityConfig::External`): its
    /// RSNE/RSNXE and FT elements arrive through
    /// [`JoinPlan::append_sme_ies`] and go out as given; the plan
    /// negotiates no AKM and holds no RSNE of its own. `mfp` is
    /// `NL80211_ATTR_USE_MFP` (mac80211 `sta->mfp`); the data/BIP suites
    /// are the owner's `JoinOptions::ciphers` (from that RSNE).
    /// `privacy` is the association's Privacy capability: `false` is the
    /// open WPS enrollee association (no ciphers, WPS element as given).
    External {
        mfp: bool,
        privacy: bool,
    },
}

/// WPS vendor element identity (Linux
/// `include/linux/ieee80211.h`: `WLAN_OUI_MICROSOFT`
/// `0x0050f2`, `WLAN_OUI_TYPE_MICROSOFT_WPS` 4): element
/// 221, OUI `00:50:F2`, type 4 (issue #2987).
pub const WPS_IE_OUI: [u8; 3] = [0x00, 0x50, 0xf2];
/// WPS vendor element type byte (see [`WPS_IE_OUI`]).
pub const WPS_IE_TYPE: u8 = 4;

/// Build a station WPS information element around `body`
/// (the supplicant-built WPS attributes): `221, len, OUI,
/// type, body`. `None` when the body cannot fit the
/// one-byte element length — never a truncated element.
pub fn wps_ie(body: &[u8]) -> Option<Vec<u8>> {
    let len = body.len().checked_add(4)?;
    if len > u8::MAX as usize {
        return None;
    }
    let mut ie = Vec::with_capacity(len + 2);
    ie.push(221);
    ie.push(len as u8);
    ie.extend_from_slice(&WPS_IE_OUI);
    ie.push(WPS_IE_TYPE);
    ie.extend_from_slice(body);
    Some(ie)
}

/// Whether `ie` is a WPS vendor element (see [`wps_ie`]):
/// exact element id, declared length covering the bytes
/// present, OUI and type all matching.
pub fn is_wps_ie(ie: &[u8]) -> bool {
    ie.len() >= 6
        && ie[0] == 221
        && ie[1] as usize == ie.len() - 2
        && ie[2..5] == WPS_IE_OUI
        && ie[5] == WPS_IE_TYPE
}

impl SecurityMode {
    /// WPA2-Personal (PSK) only.
    pub fn is_wpa2(self) -> bool {
        matches!(self, Self::Wpa2Psk)
    }
    /// SAE (WPA3-Personal).
    pub fn is_sae(self) -> bool {
        matches!(self, Self::Wpa3Sae { .. })
    }
    /// Any RSN-protected mode (Privacy bit, RSNE in the request). An
    /// unprotected external association carries no Privacy bit.
    pub fn is_rsn(self) -> bool {
        !matches!(self, Self::Open | Self::External { privacy: false, .. })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidBss,
    UnsupportedRates,
    UnsupportedSecurity,
    Protocol,
    Rejected(u16),
    Busy,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Prepared,
    AwaitAuthentication,
    AwaitAssociation,
    Associated { aid: u16 },
    Failed,
}

/// No PMK or temporal keys are stored in a frame/command plan.
#[derive(Debug)]
pub struct JoinPlan {
    own: [u8; 6],
    peer: [u8; 6],
    channel: u8,
    security: SecurityMode,
    rates: u16,
    basic: u16,
    auth: Vec<u8>,
    assoc: Vec<u8>,
    phase: Phase,
    phy_enabled: bool,
    cck14: bool,
    offered_phy: Option<phy::Offer>,
    negotiated_phy: Option<phy::Negotiated>,
    spp_amsdu: bool,
    /// SAE authentication state and the negotiated AKM/PWE.
    sae: Option<SaeJoin>,
    /// EPD-mandatory BSS joined with the EPD opt-in.
    epd: bool,
    /// The negotiated WPA2 AKM/MFP profile (`Wpa2Profile::LEGACY` otherwise).
    wpa2: Wpa2Profile,
    /// 6 GHz state of a `prepare_6ghz` plan (boxed: `JoinPlan` stays small
    /// for the 2.4/5 GHz callers' stacks).
    six_ghz: Option<Box<six_ghz::SixGhzPlan>>,
    mld: Option<Box<mlo::Context>>,
    /// Additional requested MLD links (empty for every single-link plan).
    links: Vec<MldLink>,
    /// The local non-AP MLD whose Basic MLE this plan requests with.
    mld_local: Option<mlo::Local>,
    /// The request went out as a Reassociation Request
    /// ([`reassociation_request`]); the answer is a Reassociation Response.
    reassociation: bool,
}

/// mac80211 `ieee80211_send_assoc` with a previous AP
/// (`assoc_data->prev_ap_addr`, from NL80211_ATTR_PREV_BSSID): `assoc` as a
/// Reassociation Request (subtype 2), its Current AP Address field after the
/// Listen Interval (IEEE802.11-2020 9.3.3.8). `None` for anything but a plain
/// Association Request.
pub fn reassociation_request(assoc: &[u8], current_ap: [u8; 6]) -> Option<Vec<u8>> {
    if assoc.len() < 28 || assoc[0] != 0x00 {
        return None;
    }
    let mut out = Vec::with_capacity(assoc.len() + 6);
    out.extend_from_slice(&assoc[..28]);
    out[0] = 0x20;
    out.extend_from_slice(&current_ap);
    out.extend_from_slice(&assoc[28..]);
    Some(out)
}

/// One link of a multiple-link MLD request: the actual BSS of that
/// affiliated AP, this station's physical link MAC and its local PHY.
#[derive(Clone, Copy, Debug)]
pub struct MldLinkRequest<'a> {
    pub bss: &'a Bss,
    pub own_link: [u8; 6],
    pub phy: MldLinkPhy<'a>,
}
#[derive(Clone, Copy, Debug)]
pub enum MldLinkPhy<'a> {
    /// 2.4/5GHz HT/VHT/HE/EHT profile.
    Phy(phy::LocalPhy),
    /// 6GHz HE/EHT profile.
    SixGhz(&'a six_ghz::SixGhzLocal),
}

/// An additional requested link (mlme.c `assoc_data->link[link_id]`). Its
/// per-link plan owns the offer and, after association, that link's own
/// status and negotiated rates/PHY. A rejected link grants nothing.
#[derive(Debug)]
pub struct MldLink {
    context: mlo::Context,
    plan: JoinPlan,
    status: Option<u16>,
    /// The accepted per-STA profile with the outer response inherited
    /// (mlo::link_elements), as mlme.c ieee80211_assoc_config_link parses.
    response: Vec<u8>,
}
impl MldLink {
    /// The per-link identity: same MLD addresses, this link's MACs and id.
    pub fn context(&self) -> &mlo::Context {
        &self.context
    }
    pub fn link_id(&self) -> u8 {
        self.context().link_id()
    }
    pub fn channel(&self) -> u8 {
        self.plan.channel
    }
    /// The per-STA status from the association response; `None` before it.
    pub fn status(&self) -> Option<u16> {
        self.status
    }
    pub fn accepted(&self) -> bool {
        self.status == Some(0)
    }
    /// This link's response elements (its per-STA profile with the outer
    /// response inherited); `None` unless the link was accepted.
    pub fn response_elements(&self) -> Option<&[u8]> {
        self.accepted().then_some(self.response.as_slice())
    }
    pub fn offered_phy(&self) -> Option<&phy::Offer> {
        self.plan.offered_phy.as_ref()
    }
    pub fn negotiated_phy(&self) -> Option<&phy::Negotiated> {
        self.plan.negotiated_phy.as_ref()
    }
    pub fn six_ghz(&self) -> Option<&six_ghz::SixGhzPlan> {
        self.plan.six_ghz.as_deref()
    }
    pub fn legacy_rates(&self) -> (u16, u16) {
        self.plan.legacy_rates()
    }
}

/// One affiliated link's response outcome: link id, per-STA status and,
/// for an accepted link, its negotiated legacy rates/basic set/PHY and its
/// inherited response view.
type LinkOutcome = (
    u8,
    u16,
    Option<(u16, u16, Option<phy::Negotiated>, Vec<u8>)>,
);

#[derive(Default)]
struct PrepareProfile<'a> {
    phy: Option<phy::LocalPhy>,
    six: Option<&'a six_ghz::SixGhzLocal>,
    mld: Option<mlo::Local>,
    cck14: bool,
}

/// Capability Information EPD subfield (bit13, IEEE802.11-2020 9.4.1.4).
const CAP_EPD: u16 = 0x2000;

/// AKM suites (IEEE802.11-2020 Table 9-151, OUI 00-0F-AC) whose key
/// hierarchy the owner's EAPOL/key path implements. JoinPlan negotiates
/// the AKM as wpa_supplicant `wpa_pick_key_mgmt` intersected with the
/// driver's cfg80211 `wiphy->akm_suites`: the most preferred AKM offered by
/// both the AP and this set wins, so a driver that lacks AKM 24's
/// HMAC-SHA-256 group-19 MIC falls back to SAE AKM 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AkmSet(u32);
impl AkmSet {
    /// No AKM.
    pub const NONE: Self = Self(0);
    /// PSK (AKM 2).
    pub const PSK: Self = Self(1 << rsn::AKM_PSK);
    /// PSK-SHA256 (AKM 6): AES-128-CMAC EAPOL MIC, SHA-256 KDF.
    pub const PSK_SHA256: Self = Self(1 << rsn::AKM_PSK_SHA256);
    /// SAE (AKM 8).
    pub const SAE: Self = Self(1 << rsn::AKM_SAE);
    /// SAE-EXT-KEY (AKM 24, group-dependent HMAC-SHA-2 EAPOL MIC).
    pub const SAE_EXT_KEY: Self = Self(1 << rsn::AKM_SAE_EXT_KEY);
    /// The AKMs JoinPlan negotiated before `JoinOptions::akms` existed:
    /// PSK, SAE and SAE-EXT-KEY. This is the default.
    pub const LEGACY: Self = Self(Self::PSK.0 | Self::SAE.0 | Self::SAE_EXT_KEY.0);
    /// Every AKM JoinPlan can negotiate.
    pub const ALL: Self = Self(Self::LEGACY.0 | Self::PSK_SHA256.0);
    /// Union.
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    /// This set without `other`.
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
    /// True when the standard (00-0F-AC) suite type is in the set.
    pub const fn contains_suite(self, suite_type: u8) -> bool {
        suite_type < 32 && self.0 & (1 << suite_type) != 0
    }
}
impl Default for AkmSet {
    fn default() -> Self {
        Self::LEGACY
    }
}

/// wpa_supplicant `ieee80211w` policy for a `SecurityMode::Wpa2Psk` plan.
/// SAE always requires PMF and ignores it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Pmf {
    /// `ieee80211w=0`: no MFPC; an MFPR AP is refused (the default).
    #[default]
    Disabled,
    /// `ieee80211w=1`: advertise MFPC; PMF is in force when the AP sets MFPC.
    Optional,
    /// `ieee80211w=2`: advertise MFPC|MFPR; an AP without MFPC is refused.
    Required,
}

/// Native framing and key-path opt-ins for `JoinPlan::prepare_with_options`.
/// Construct with `JoinOptions::default()` and the `with_*` builders (or
/// `..Default::default()`): new fields are added with behaviour-preserving
/// defaults.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JoinOptions {
    /// The owner's data path implements EtherType Protocol Discrimination
    /// (`station_security::Security::with_epd`). The request then sets the
    /// Capability EPD subfield and an EPD-mandatory BSS (selector 124) is
    /// admitted.
    pub epd: bool,
    /// AKMs the owner's key path implements (default `AkmSet::LEGACY`).
    pub akms: AkmSet,
    /// WPA2-PSK management-frame protection policy (default disabled).
    pub pmf: Pmf,
    /// The cipher suites the supplicant selected (`sm->pairwise_cipher`,
    /// `group_cipher`, `mgmt_group_cipher`); `None` is CCMP-128 with
    /// BIP-CMAC-128 ([`rsn::Ciphers::LEGACY`]). The AP must offer them.
    pub ciphers: Option<rsn::Ciphers>,
}
impl JoinOptions {
    pub fn with_epd(mut self, epd: bool) -> Self {
        self.epd = epd;
        self
    }
    pub fn with_akms(mut self, akms: AkmSet) -> Self {
        self.akms = akms;
        self
    }
    pub fn with_pmf(mut self, pmf: Pmf) -> Self {
        self.pmf = pmf;
        self
    }
    pub fn with_ciphers(mut self, ciphers: rsn::Ciphers) -> Self {
        self.ciphers = Some(ciphers);
        self
    }
}

/// The negotiated WPA2-Personal profile: AKM 2 or 6 and the RSN
/// Capabilities MFPC/MFPR bits of the station RSNE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Wpa2Profile {
    akm: u8,
    mfp: u16,
    /// Both RSNEs set MFPC: PMF is in force.
    pmf: bool,
    ciphers: rsn::Ciphers,
}
impl Wpa2Profile {
    const LEGACY: Self = Self {
        akm: rsn::AKM_PSK,
        mfp: 0,
        pmf: false,
        ciphers: rsn::Ciphers::LEGACY,
    };
    fn rsne(self, spp_amsdu: bool) -> RsnIe {
        let mut rsne = RsnIe::wpa2_psk_ccmp();
        rsne.group_cipher = Suite::standard(self.ciphers.group);
        rsne.pairwise_ciphers = vec![Suite::standard(self.ciphers.pairwise)];
        // wpa_gen_wpa_ie_rsn names a non-default management cipher (and
        // omits BIP-CMAC-128) under MFPC.
        if self.mfp != 0 && self.ciphers.group_mgmt != rsn::CIPHER_BIP_CMAC_128 {
            rsne.group_management_cipher = Some(Suite::standard(self.ciphers.group_mgmt));
        }
        rsne.akms = vec![Suite::standard(self.akm)];
        rsne.rsn_capabilities = self.mfp
            | if spp_amsdu {
                rsn::RSN_CAP_SPP_AMSDU_CAPABLE
            } else {
                0
            };
        rsne
    }
    /// wpa_supplicant `wpa_supplicant_set_suites` for WPA-PSK /
    /// WPA-PSK-SHA256 with `ieee80211w` = `pmf`.
    fn negotiate(
        ap: &RsnIe,
        akms: AkmSet,
        pmf: Pmf,
        ciphers: Option<rsn::Ciphers>,
    ) -> Result<Self, Error> {
        let ciphers = ciphers.unwrap_or(rsn::Ciphers::LEGACY);
        let ap_mfpc = ap.rsn_capabilities & rsn::RSN_CAP_MFP_CAPABLE != 0;
        let ap_mfpr = ap.rsn_capabilities & rsn::RSN_CAP_MFP_REQUIRED != 0;
        if !ciphers.valid()
            || !ciphers.offered_by(ap, false)
            || ap.rsn_capabilities & rsn::RSN_CAP_NO_PAIRWISE != 0
            // "MFP required by AP but disabled locally".
            || (ap_mfpr && pmf == Pmf::Disabled)
            // "PMF required but AP not MFP capable".
            || (pmf == Pmf::Required && !ap_mfpc)
            // The AP's management cipher must be the selected one.
            || (pmf != Pmf::Disabled && ap_mfpc && !ciphers.offered_by(ap, true))
        {
            return Err(Error::UnsupportedSecurity);
        }
        // wpa_pick_key_mgmt: PSK-SHA256 before PSK.
        let akm = [rsn::AKM_PSK_SHA256, rsn::AKM_PSK]
            .into_iter()
            .find(|akm| akms.contains_suite(*akm) && ap.akms.contains(&Suite::standard(*akm)))
            .ok_or(Error::UnsupportedSecurity)?;
        let mfp = match pmf {
            Pmf::Disabled => 0,
            Pmf::Optional => rsn::RSN_CAP_MFP_CAPABLE,
            Pmf::Required => rsn::RSN_CAP_MFP_CAPABLE | rsn::RSN_CAP_MFP_REQUIRED,
        };
        Ok(Self {
            akm,
            mfp,
            pmf: mfp != 0 && ap_mfpc,
            ciphers,
        })
    }
}

/// BSS membership selectors (IEEE802.11-2020 Table 9-80 as amended;
/// Linux include/linux/ieee80211.h `BSS_MEMBERSHIP_SELECTOR_*`), recorded
/// as bits of `RateElements::selectors`.
pub(crate) const SEL_HT: u8 = 1; // 127
pub(crate) const SEL_VHT: u8 = 2; // 126
pub(crate) const SEL_SAE_H2E: u8 = 4; // 123
pub(crate) const SEL_HE: u8 = 8; // 122
pub(crate) const SEL_EHT: u8 = 16; // 121
pub(crate) const SEL_UHR: u8 = 32; // 120
pub(crate) const SEL_GLK: u8 = 64; // 125
pub(crate) const SEL_EPD: u8 = 128; // 124
/// PHY selectors recognized by the opt-in PHY path; each is admitted only
/// when the corresponding PHY is actually negotiated.
pub(crate) const SEL_PHY: u8 = SEL_HT | SEL_VHT | SEL_HE | SEL_EHT | SEL_UHR;
fn selector_bit(value: u8) -> u8 {
    match value {
        127 => SEL_HT,
        126 => SEL_VHT,
        125 => SEL_GLK,
        124 => SEL_EPD,
        123 => SEL_SAE_H2E,
        122 => SEL_HE,
        121 => SEL_EHT,
        120 => SEL_UHR,
        _ => 0,
    }
}

#[derive(Default)]
struct RateElements {
    supported: bool,
    extended: bool,
    rates: u16,
    basic: u16,
    /// Membership selectors this context can evaluate; others fail closed
    /// while the element is parsed.
    allowed: u8,
    selectors: u8,
}
impl RateElements {
    fn observe(&mut self, id: u8, body: &[u8]) -> Result<(), Error> {
        let seen = match id {
            1 if body.len() <= 8 => &mut self.supported,
            50 => &mut self.extended,
            1 => return Err(Error::InvalidBss),
            _ => return Ok(()),
        };
        if body.is_empty() || *seen {
            return Err(Error::InvalidBss);
        }
        *seen = true;
        for rate in body {
            if let Some(index) = RATES.iter().position(|local| *local == rate & 127) {
                self.rates |= 1 << index;
                if rate & 128 != 0 {
                    self.basic |= 1 << index;
                }
            } else if rate & 128 != 0 && self.allowed & selector_bit(rate & 127) != 0 {
                self.selectors |= selector_bit(rate & 127);
            } else if rate & 128 != 0 {
                // Unknown basic rates and selectors this context cannot
                // negotiate fail closed. Unknown optional rates do not
                // become offers.
                return Err(Error::UnsupportedRates);
            }
        }
        Ok(())
    }
}

fn unicast(address: [u8; 6]) -> bool {
    address != [0; 6] && address[0] & 1 == 0
}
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
/// Observe one unmodified legacy management MPDU, without FCS. The channel
/// comes from the retained radio, never a caller RX label or an untrusted IE.
/// Signal is already converted to dBm by that driver's native status decoder.
pub fn observe(
    frame: &impl crate::station_security::RawFrame,
    channel: u8,
    own: [u8; 6],
    signal_dbm: Option<i8>,
) -> Result<ObservedBss, Error> {
    observe_inner(frame, channel, own, signal_dbm, None, false, false)
}
/// Opt into factual HT/VHT admission from the actual retained raw BSS.
/// The local profile does not confer channel, transmit or association rights.
pub fn observe_with_phy(
    frame: &impl crate::station_security::RawFrame,
    channel: u8,
    own: [u8; 6],
    signal_dbm: Option<i8>,
    local: &phy::LocalPhy,
) -> Result<ObservedBss, Error> {
    observe_inner(frame, channel, own, signal_dbm, Some(local), false, false)
}
/// Explicit CCK-only channel14 observer. Native callers must prove actual
/// typed2.4GHz2484MHz/CCK-only RX/source/CRC permission; this parser grants none.
/// Ordinary observe/observe_with_phy keep rejecting14.
pub fn observe_cck14(
    frame: &impl crate::station_security::RawFrame,
    own: [u8; 6],
    signal_dbm: Option<i8>,
) -> Result<ObservedBss, Error> {
    observe_inner(frame, 14, own, signal_dbm, None, true, false)
}
/// Explicit-band 6 GHz observer (cfg80211 `cfg80211_inform_bss_frame_data`
/// on an `NL80211_BAND_6GHZ` channel): the observed Bss carries
/// `band = Some(Ghz6)` so a 6 GHz primary is never read as a 2.4/5 GHz
/// number. No DS Parameter Set is expected on 6 GHz; one naming another
/// channel is refused as on the other bands. This grants no channel,
/// transmit or association right.
pub fn observe_6ghz(
    frame: &impl crate::station_security::RawFrame,
    channel: u8,
    own: [u8; 6],
    signal_dbm: Option<i8>,
) -> Result<ObservedBss, Error> {
    if channel::frequency_in(channel::Band::Ghz6, channel).is_none() {
        return Err(Error::InvalidBss);
    }
    let mut observed = observe_inner(frame, channel, own, signal_dbm, None, false, true)?;
    observed.bss.band = Some(channel::Band::Ghz6);
    Ok(observed)
}
fn forbidden_cck14_phy(id: u8, body: &[u8]) -> bool {
    matches!(id, 45 | 61 | 191 | 192)
        || id == 255
            && body
                .first()
                .is_some_and(|ext| matches!(*ext, 35 | 36 | 59 | 106 | 107 | 108))
}
fn observe_inner(
    frame: &impl crate::station_security::RawFrame,
    channel: u8,
    own: [u8; 6],
    signal_dbm: Option<i8>,
    local: Option<&phy::LocalPhy>,
    cck14: bool,
    six: bool,
) -> Result<ObservedBss, Error> {
    let bytes = frame.bytes();
    if !frame.unmodified()
        || if cck14 {
            channel != 14 || local.is_some()
        } else if six {
            local.is_some()
        } else {
            channel::band(channel).is_none()
        }
        || !unicast(own)
        || !(36..=2084).contains(&bytes.len())
        || !matches!(bytes[0], 0x50 | 0x80)
        || bytes[1] & 0xc7 != 0
        || bytes[22] & 15 != 0
        || bytes[10..16] == own
        || !unicast(bytes[10..16].try_into().map_err(|_| Error::InvalidBss)?)
        || bytes[10..16] != bytes[16..22]
        || bytes[0] == 0x80 && bytes[4..10] != [255; 6]
        || bytes[0] == 0x50 && bytes[4..10] != own
    {
        return Err(Error::InvalidBss);
    }
    let capability = u16::from_le_bytes([bytes[34], bytes[35]]);
    let beacon_interval = u16::from_le_bytes([bytes[32], bytes[33]]);
    if capability & 3 != 1 || beacon_interval == 0 {
        return Err(Error::InvalidBss);
    }
    let (mut ssid, mut ap_rsne, mut ap_rsnxe) = (None, None, None);
    let mut ds_seen = false;
    // A scan observation also records an SAE-H2E-only BSS; JoinPlan admits
    // it only for an SAE H2E security mode.
    let mut rates = RateElements {
        allowed: if local.is_some() { SEL_PHY } else { 0 } | SEL_SAE_H2E,
        ..Default::default()
    };
    ies(&bytes[36..], |id, body| {
        if cck14 && forbidden_cck14_phy(id, body) {
            return Err(Error::UnsupportedRates);
        }
        match id {
            0 => {
                if ssid.is_some() || body.len() > 32 {
                    return Err(Error::InvalidBss);
                }
                ssid = Some(body.to_vec());
            }
            1 | 50 => rates.observe(id, body)?,
            3 => {
                if ds_seen || body != [channel] {
                    return Err(Error::InvalidBss);
                }
                ds_seen = true;
            }
            48 => {
                if ap_rsne.is_some() {
                    return Err(Error::InvalidBss);
                }
                ap_rsne = Some(body.to_vec());
            }
            244 => {
                if ap_rsnxe.is_some() || body.is_empty() {
                    return Err(Error::InvalidBss);
                }
                ap_rsnxe = Some(body.to_vec());
            }
            _ => {}
        }
        Ok(())
    })?;
    if !rates.supported || rates.rates == 0 || rates.basic == 0 || cck14 && rates.rates & !15 != 0 {
        return Err(Error::UnsupportedRates);
    }
    if let Some(local) = local {
        phy::Offer::prepare(*local, &bytes[36..], channel, rates.selectors)?;
    }
    Ok(ObservedBss {
        bss: Bss {
            bssid: bytes[10..16].try_into().map_err(|_| Error::InvalidBss)?,
            ssid: ssid.ok_or(Error::InvalidBss)?,
            channel,
            band: if cck14 {
                Some(channel::Band::Ghz2)
            } else {
                channel::band(channel)
            },
            signal_dbm,
            capability,
            beacon_interval,
            information_elements: bytes[36..].to_vec(),
        },
        ap_rsne,
        ap_rsnxe,
        rates: rates.rates,
        basic_rates: rates.basic,
    })
}
/// The RSNA a native owner will negotiate itself for a request whose extra
/// elements came from a supplicant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmeRsna {
    Open,
    /// WPA2-PSK without management-frame protection.
    Wpa2Psk,
    /// WPA2-Personal as the owner negotiates it: AKM `akm` (PSK 2 or
    /// PSK-SHA256 6) and the RSN Capabilities MFPC/MFPR bits `mfp` of the
    /// station RSNE (`Wpa2Psk` is `{ akm: 2, mfp: 0 }`).
    Wpa2 {
        akm: u8,
        mfp: u16,
    },
    /// WPA3-Personal: SAE, CCMP-128, PMF required.
    Wpa3Sae,
    /// An external supplicant's association: at most one RSNE (transmitted
    /// as given), its RSNXE and FT (MDE/FTE/TIE) elements, or a WPA element
    /// (TKIP), or no security element (WEP).
    External,
}

/// The RSN element wpa_supplicant puts in a WPA2-Personal request
/// (`wpa_gen_wpa_ie_rsn`): one group and one pairwise data cipher
/// (CCMP-128/256, GCMP-128/256), the one selected AKM, exactly the
/// MFPC/MFPR bits the owner negotiates, no PMKID, and — under PMF only — a
/// BIP group management cipher, spelled out or omitted (BIP-CMAC-128).
/// Replay-counter bits are already cleared.
fn sme_wpa2_rsne(rsn: &RsnIe, akm: u8, mfp: u16) -> bool {
    matches!(akm, rsn::AKM_PSK | rsn::AKM_PSK_SHA256)
        && rsn.version == 1
        && rsn::Ciphers::of_station(rsn).is_some()
        && rsn.akms == [Suite::standard(akm)]
        && rsn.rsn_capabilities == mfp
        && rsn.pmkids.is_empty()
        && (mfp != 0 || rsn.group_management_cipher.is_none())
}

/// The RSN element wpa_supplicant puts in an SAE request with
/// `ieee80211w=2` (`wpa_gen_wpa_ie_rsn`): one group and one pairwise data
/// cipher, one SAE AKM (8, or 24 for SAE-EXT-KEY), MFPC|MFPR, no PMKID,
/// and a BIP group management cipher spelled out or left to its default.
/// Replay-counter bits are already cleared by the caller.
fn sme_sae_rsne(rsn: &RsnIe) -> bool {
    rsn.version == 1
        && rsn::Ciphers::of_station(rsn).is_some()
        && (rsn.akms == [Suite::standard(rsn::AKM_SAE)]
            || rsn.akms == [Suite::standard(rsn::AKM_SAE_EXT_KEY)])
        && rsn.rsn_capabilities == rsn::RSN_CAP_MFP_CAPABLE | rsn::RSN_CAP_MFP_REQUIRED
        && rsn.pmkids.is_empty()
}

pub fn validate_sme_ies(bytes: &[u8], protected: bool) -> Result<(), Error> {
    validate_sme_ies_for(
        bytes,
        if protected {
            SmeRsna::Wpa2Psk
        } else {
            SmeRsna::Open
        },
    )
}

/// [`validate_sme_ies`] for the RSNA the owner will negotiate. For SAE the
/// supplicant's RSN element must describe WPA3-Personal with PMF required,
/// and its RSNXE may only be the one-octet SAE hash-to-element capability
/// (`wpa_gen_rsnxe`); the owner sends its own RSNE and RSNXE in their place.
pub fn validate_sme_ies_for(bytes: &[u8], rsna: SmeRsna) -> Result<(), Error> {
    if bytes.len() > 2048 {
        return Err(Error::InvalidBss);
    }
    let mut rsn_seen = false;
    ies(bytes, |id, body| match id {
        0 | 1 | 50 => Err(Error::InvalidBss),
        48 => {
            if rsn_seen {
                return Err(Error::InvalidBss);
            }
            rsn_seen = true;
            let mut rsn = RsnIe::decode_body(body).ok_or(Error::InvalidBss)?;
            // The PTKSA/GTKSA replay-counter counts (RSN Capabilities bits
            // 2..=5) describe the sender's receive counters, not the suite
            // being negotiated. wpa_supplicant sets PTKSA to 16 counters
            // (0x000c) for every AP that has WMM (`rsn_supp_capab`). The
            // element is replaced by the native owner's own RSNE before the
            // first transmission, so only its selection is compared.
            rsn.rsn_capabilities &=
                !(rsn::RSN_CAP_PTKSA_REPLAY_COUNTER_MASK | rsn::RSN_CAP_GTKSA_REPLAY_COUNTER_MASK);
            let admitted = match rsna {
                SmeRsna::External => true,
                SmeRsna::Open => false,
                SmeRsna::Wpa2Psk => rsn == RsnIe::wpa2_psk_ccmp(),
                SmeRsna::Wpa2 { akm, mfp } => sme_wpa2_rsne(&rsn, akm, mfp),
                SmeRsna::Wpa3Sae => sme_sae_rsne(&rsn),
            };
            if !admitted {
                return Err(Error::UnsupportedSecurity);
            }
            Ok(())
        }
        244 if rsna == SmeRsna::Wpa3Sae && body == [rsn::RSNX_CAP_SAE_H2E] => Ok(()),
        54..=56 | 244 if rsna == SmeRsna::External => Ok(()),
        54..=56 | 244 => Err(Error::UnsupportedSecurity),
        45 | 191 => Err(Error::UnsupportedRates),
        255 if body.is_empty() => Err(Error::InvalidBss),
        255 if body
            .first()
            .is_some_and(|id| matches!(*id, 35 | 36 | 108 | 109)) =>
        {
            Err(Error::UnsupportedRates)
        }
        // A WPA (pre-RSN, TKIP) element goes out as given from an external
        // supplicant (mac80211 copies `req->ie`).
        221 if body.starts_with(&[0, 0x50, 0xf2, 1]) && rsna == SmeRsna::External => Ok(()),
        221 if body.starts_with(&[0, 0x50, 0xf2, 1]) => Err(Error::UnsupportedSecurity),
        221 if body.starts_with(&[0, 0x50, 0xf2, 2]) => Err(Error::UnsupportedRates),
        221 if body.len() < 3 => Err(Error::InvalidBss),
        _ => Ok(()),
    })?;
    // An external supplicant may also associate with a WPA element or, for
    // WEP (NL80211_ATTR_PRIVACY without an RSNE), with no security element
    // at all; its owner decides which it admits.
    let _ = rsn_seen;
    Ok(())
}
fn management(subtype: u8, own: [u8; 6], peer: [u8; 6]) -> Vec<u8> {
    let mut frame = vec![0; 24];
    frame[0] = subtype;
    frame[4..10].copy_from_slice(&peer);
    frame[10..16].copy_from_slice(&own);
    frame[16..22].copy_from_slice(&peer);
    frame
}
impl JoinPlan {
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn channel(&self) -> u8 {
        self.channel
    }
    pub fn security(&self) -> SecurityMode {
        self.security
    }

    /// Append validated optional SME elements before the first transmission.
    /// Its RSNE is checked above and replaced by the driver's negotiated one.
    /// Advertise SPP A-MSDU Capable (RSN Capabilities bit10, IEEE802.11-2020
    /// 9.4.2.24.4) in the WPA2 association-request RSNE before first
    /// transmission. Only a native owner whose CCMP path keeps A-MSDU Present
    /// in the AAD (`station_security::Security` with this `rsn_body()`) may
    /// opt in; SPP is in force only if the AP RSNE also sets the bit.
    pub fn enable_spp_amsdu(&mut self) -> Result<(), Error> {
        if self.cck14 {
            return Err(Error::UnsupportedRates);
        }
        if self.phase != Phase::Prepared {
            return Err(Error::Busy);
        }
        if !self.security.is_wpa2() {
            return Err(Error::UnsupportedSecurity);
        }
        // Fixed fields: 24-byte header, Capability and Listen Interval.
        let mut at = 28;
        while at + 2 <= self.assoc.len() {
            let len = usize::from(self.assoc[at + 1]);
            if self.assoc[at] == 48 {
                let body = self
                    .assoc
                    .get_mut(at + 2..at + 2 + len)
                    .ok_or(Error::Protocol)?;
                let caps = body.len().checked_sub(2).ok_or(Error::Protocol)?;
                let value = u16::from_le_bytes([body[caps], body[caps + 1]])
                    | rsn::RSN_CAP_SPP_AMSDU_CAPABLE;
                body[caps..].copy_from_slice(&value.to_le_bytes());
                self.spp_amsdu = true;
                return Ok(());
            }
            at += 2 + len;
        }
        Err(Error::Protocol)
    }
    pub fn append_sme_ies(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.phase != Phase::Prepared {
            return Err(Error::Busy);
        }
        if self.assoc.len().saturating_add(bytes.len()) > 4096 {
            return Err(Error::InvalidBss);
        }
        let rsna = match self.security {
            SecurityMode::Open => SmeRsna::Open,
            // The profile negotiated with the AP: the supplicant's RSNE must
            // name the same AKM and MFPC/MFPR bits the owner will send.
            SecurityMode::Wpa2Psk => SmeRsna::Wpa2 {
                akm: self.wpa2.akm,
                mfp: self.wpa2.mfp,
            },
            SecurityMode::Wpa3Sae { .. } => SmeRsna::Wpa3Sae,
            SecurityMode::External { .. } => SmeRsna::External,
        };
        validate_sme_ies_for(bytes, rsna)?;
        if self.cck14 {
            ies(bytes, |id, body| {
                if forbidden_cck14_phy(id, body) {
                    Err(Error::UnsupportedRates)
                } else {
                    Ok(())
                }
            })?;
        }
        if self.mld.is_some() {
            ies(bytes, |id, body| {
                if id == 242 || id == 255 && body.first() == Some(&mlo::EXT_MULTI_LINK) {
                    return Err(Error::InvalidBss);
                }
                Ok(())
            })?;
        }
        if self.six_ghz.is_some() {
            // HT and VHT are not allowed on 6 GHz (mac80211 never adds HT
            // or VHT Capabilities to a 6 GHz association request).
            ies(bytes, |id, _| {
                if matches!(id, 45 | 61 | 191 | 192) {
                    Err(Error::UnsupportedRates)
                } else {
                    Ok(())
                }
            })?;
        }
        if self.phy_enabled {
            ies(bytes, |id, _| {
                if matches!(id, 61 | 192) {
                    Err(Error::UnsupportedRates)
                } else {
                    Ok(())
                }
            })?;
        }
        // The negotiated RSNE is already in the request; under SAE so is
        // the owner's RSNXE (`SaeJoin::station_rsnxe`). An external
        // supplicant's RSNE/RSNXE are the only ones and go out as given.
        let own_rsnxe = rsna == SmeRsna::Wpa3Sae;
        let external = rsna == SmeRsna::External;
        ies(bytes, |id, body| {
            if external || id != 48 && !(own_rsnxe && id == 244) {
                self.assoc.extend_from_slice(&[id, body.len() as u8]);
                self.assoc.extend_from_slice(body);
            }
            Ok(())
        })
    }
    pub fn prepare(
        bss: &Bss,
        own: [u8; 6],
        ssid: &[u8],
        security: SecurityMode,
    ) -> Result<Self, Error> {
        Self::prepare_inner(
            bss,
            own,
            ssid,
            security,
            JoinOptions::default(),
            PrepareProfile::default(),
        )
    }
    /// Explicit CCK-only14 plan. Requires original typed2.4GHz14 BSS facts and
    /// only CCK rates, with no HT/VHT/HE/EHT/MLD profile or PHY-membership alias.
    /// This preserves ordinary constructors/refusals and supplies no RF grant;
    /// the same SSID/RSN/PMF/SAE and response validation remains mandatory.
    pub fn prepare_cck14(
        bss: &Bss,
        own: [u8; 6],
        ssid: &[u8],
        security: SecurityMode,
        options: JoinOptions,
    ) -> Result<Self, Error> {
        Self::prepare_inner(
            bss,
            own,
            ssid,
            security,
            options,
            PrepareProfile {
                cck14: true,
                ..Default::default()
            },
        )
    }
    /// Prepare using an implementation profile derived by the native owner.
    /// AP facts are reparsed and bound here, never accepted as an external grant.
    pub fn prepare_with_phy(
        bss: &Bss,
        own: [u8; 6],
        ssid: &[u8],
        security: SecurityMode,
        local: phy::LocalPhy,
    ) -> Result<Self, Error> {
        Self::prepare_inner(
            bss,
            own,
            ssid,
            security,
            JoinOptions::default(),
            PrepareProfile {
                phy: Some(local),
                ..Default::default()
            },
        )
    }
    pub fn offered_phy(&self) -> Option<&phy::Offer> {
        self.offered_phy.as_ref()
    }
    pub fn negotiated_phy(&self) -> Option<&phy::Negotiated> {
        self.negotiated_phy.as_ref()
    }
    /// Prepare with optional PHY and the explicit native framing opt-ins of
    /// `JoinOptions`. `prepare`/`prepare_with_phy` use the defaults.
    pub fn prepare_with_options(
        bss: &Bss,
        own: [u8; 6],
        ssid: &[u8],
        security: SecurityMode,
        local: Option<phy::LocalPhy>,
        options: JoinOptions,
    ) -> Result<Self, Error> {
        Self::prepare_inner(
            bss,
            own,
            ssid,
            security,
            options,
            PrepareProfile {
                phy: local,
                ..Default::default()
            },
        )
    }
    /// Prepare a 6 GHz station plan. `bss.band` must be `Some(Band::Ghz6)`
    /// and its HE Operation must carry 6 GHz Operation Information;
    /// `six_ghz::plan` admits it against `local`'s regulatory rule and
    /// derives the channel, width and HE/EHT facts (`six_ghz()`).
    ///
    /// The 802.11ax 6 GHz security rule (IEEE802.11-2024 12.13.2: no open,
    /// WEP, TKIP or PSK AKM, PMF required; WPA3 SAE must use H2E) is not
    /// enforced by Linux v7.2 mac80211/cfg80211 on the station side; it is
    /// wpa_supplicant's 6 GHz BSS filter. NARF has no separate BSS filter,
    /// so the plan applies it: `Open` and `Wpa2Psk` are
    /// `UnsupportedSecurity`, and `Wpa3Sae` must resolve to hash-to-element
    /// (an AP or policy that only allows hunting-and-pecking is refused).
    /// SAE already requires an MFP-capable AP and sends MFPC|MFPR.
    /// OWE is not a `SecurityMode` and so cannot be joined either.
    ///
    /// The request carries no HT/VHT Capabilities; after RSNE/RSNXE it
    /// sends HE Capabilities, HE 6 GHz Band Capabilities, Non-AP STA
    /// Regulatory Connectivity and (if negotiated) EHT Capabilities.
    pub fn prepare_6ghz(
        bss: &Bss,
        own: [u8; 6],
        ssid: &[u8],
        security: SecurityMode,
        local: &six_ghz::SixGhzLocal,
        options: JoinOptions,
    ) -> Result<Self, Error> {
        Self::prepare_inner(
            bss,
            own,
            ssid,
            security,
            options,
            PrepareProfile {
                six: Some(local),
                ..Default::default()
            },
        )
    }

    /// Opt into a single associated link as a non-AP MLD. The link MACs
    /// remain physical packet/native-key identities; only management/SAE/PTK
    /// identity uses the Basic MLE's MLD addresses. EHT and PMF are required.
    pub fn prepare_mld(
        bss: &Bss,
        own_link: [u8; 6],
        ssid: &[u8],
        security: SecurityMode,
        phy: phy::LocalPhy,
        options: JoinOptions,
        mld: mlo::Local,
    ) -> Result<Self, Error> {
        Self::prepare_inner(
            bss,
            own_link,
            ssid,
            security,
            options,
            PrepareProfile {
                phy: Some(phy),
                six: None,
                mld: Some(mld),
                cck14: false,
            },
        )
    }
    pub fn prepare_mld_6ghz(
        bss: &Bss,
        own_link: [u8; 6],
        ssid: &[u8],
        security: SecurityMode,
        six: &six_ghz::SixGhzLocal,
        options: JoinOptions,
        mld: mlo::Local,
    ) -> Result<Self, Error> {
        Self::prepare_inner(
            bss,
            own_link,
            ssid,
            security,
            options,
            PrepareProfile {
                phy: None,
                six: Some(six),
                mld: Some(mld),
                cck14: false,
            },
        )
    }
    /// Request further affiliated links of the same AP MLD in one association
    /// (mlme.c ieee80211_mgd_assoc / ieee80211_assoc_add_ml_elem). `assoc`
    /// is the link the frames are exchanged on. Every other link is prepared
    /// from its own actual BSS with the same SSID/security rules and must
    /// carry a Basic MLE naming the same AP MLD with a distinct Link ID; its
    /// rates and PHY capabilities form one COMPLETE per-STA profile with
    /// Non-Inheritance against the assoc link. RSN/RSNXE are inherited and
    /// must negotiate identically. Requesting a link creates no native owner.
    pub fn prepare_mld_links(
        assoc: MldLinkRequest<'_>,
        extra: &[MldLinkRequest<'_>],
        ssid: &[u8],
        security: SecurityMode,
        options: JoinOptions,
        mld: mlo::Local,
    ) -> Result<Self, Error> {
        if extra.is_empty() || extra.len() >= 15 {
            return Err(Error::InvalidBss);
        }
        let mut plan = Self::prepare_link(assoc, ssid, security, options, mld)?;
        let context = *plan.mld.as_deref().ok_or(Error::InvalidBss)?;
        let mut seen = 1u16 << context.link_id();
        let mut macs = vec![context.own_link(), context.peer_link()];
        for request in extra {
            let link = Self::prepare_link(*request, ssid, security, options, mld)?;
            let other = *link.mld.as_deref().ok_or(Error::InvalidBss)?;
            if other.peer_mld() != context.peer_mld()
                || seen & (1 << other.link_id()) != 0
                || macs.contains(&other.own_link())
                || macs.contains(&other.peer_link())
            {
                return Err(Error::InvalidBss);
            }
            if link.akm() != plan.akm()
                || link.pmf() != plan.pmf()
                || link.rsn_body() != plan.rsn_body()
            {
                return Err(Error::UnsupportedSecurity);
            }
            seen |= 1 << other.link_id();
            macs.extend_from_slice(&[other.own_link(), other.peer_link()]);
            plan.links.push(MldLink {
                context: other,
                plan: link,
                status: None,
                response: Vec::new(),
            });
        }
        // Replace the one-link request MLE with the per-STA profiles form,
        // at the same position (before EHT Capabilities).
        let single = mld.request_element();
        let mut start = 28;
        while plan.assoc.get(start..start + single.len()) != Some(&single[..]) {
            let length = *plan.assoc.get(start + 1).ok_or(Error::InvalidBss)?;
            start += 2 + usize::from(length);
        }
        plan.assoc.drain(start..start + single.len());
        let element = plan.mld_request_element(&plan.assoc[28..])?;
        mlo::insert_request_element(&mut plan.assoc, 28, &element);
        Ok(plan)
    }
    /// The Basic MLE for an association request whose other elements are
    /// `outer` (mlme.c ieee80211_assoc_add_ml_elem): one COMPLETE per-STA
    /// profile per requested further link, each with Non-Inheritance
    /// computed against the actual outer frame. A native owner that builds
    /// its own request bytes passes them here so the profiles inherit
    /// exactly what that frame carries. A single-link plan yields its
    /// one-link element.
    pub fn mld_request_element(&self, outer: &[u8]) -> Result<Vec<u8>, Error> {
        let mld = self.mld_local.ok_or(Error::InvalidBss)?;
        if self.links.is_empty() {
            return Ok(mld.request_element());
        }
        let outer = mlo::present_elements(outer)?;
        let mut profiles = Vec::new();
        for link in &self.links {
            let (capability, elements) = link.plan.profile_elements()?;
            mlo::push_request_profile(
                &mut profiles,
                link.link_id(),
                link.context().own_link(),
                capability,
                &elements,
                &outer,
            )?;
        }
        Ok(mld.request_element_with_profiles(&profiles))
    }
    fn prepare_link(
        request: MldLinkRequest<'_>,
        ssid: &[u8],
        security: SecurityMode,
        options: JoinOptions,
        mld: mlo::Local,
    ) -> Result<Self, Error> {
        match request.phy {
            MldLinkPhy::Phy(phy) => Self::prepare_mld(
                request.bss,
                request.own_link,
                ssid,
                security,
                phy,
                options,
                mld,
            ),
            MldLinkPhy::SixGhz(six) => Self::prepare_mld_6ghz(
                request.bss,
                request.own_link,
                ssid,
                security,
                six,
                options,
                mld,
            ),
        }
    }
    /// The per-link capability field and the elements ieee80211_add_link_elems
    /// writes for a non-assoc link: rates and PHY capabilities only. SSID,
    /// RSN, RSNXE and the MLE stay in the outer frame and are inherited.
    fn profile_elements(&self) -> Result<(u16, Vec<u8>), Error> {
        let capability = u16::from_le_bytes([self.assoc[24], self.assoc[25]]);
        let mut elements = Vec::new();
        ies(&self.assoc[28..], |id, body| {
            let outer_only = matches!(id, 0 | 48 | 244)
                || id == 255 && body.first() == Some(&mlo::EXT_MULTI_LINK);
            if !outer_only {
                elements.extend_from_slice(&[id, body.len() as u8]);
                elements.extend_from_slice(body);
            }
            Ok(())
        })?;
        Ok((capability, elements))
    }
    /// Additional requested MLD links, in request order. Before association
    /// these are offers; afterwards each carries its per-STA status.
    pub fn mld_links(&self) -> &[MldLink] {
        &self.links
    }
    /// Selected immutable candidate identity; successful association and a
    /// current native RF/key grant are separate requirements.
    pub fn mld(&self) -> Option<&mlo::Context> {
        self.mld.as_deref()
    }
    /// The negotiated 6 GHz operation, power type, channel/width and HE
    /// (and EHT) facts of a `prepare_6ghz` plan; `None` on 2.4/5 GHz.
    pub fn six_ghz(&self) -> Option<&six_ghz::SixGhzPlan> {
        self.six_ghz.as_deref()
    }
    /// True when this BSS mandates EtherType Protocol Discrimination (EPD
    /// membership selector 124) and both the AP and this station advertise
    /// the Capability Information EPD subfield: every MSDU of the
    /// association, including EAPOL, uses EPD framing
    /// (`station_security::Security::with_epd`).
    pub fn epd(&self) -> bool {
        self.epd
    }
    /// The negotiated AKM: PSK/PSK-SHA256 for `Wpa2Psk`, SAE/SAE-EXT-KEY
    /// for `Wpa3Sae`, `None` for an open plan.
    pub fn akm(&self) -> Option<crate::eapol::KeyMgmt> {
        if let Some(sae) = self.sae.as_ref() {
            return Some(sae.akm());
        }
        self.security
            .is_wpa2()
            .then(|| crate::eapol::KeyMgmt::from_suite_type(self.wpa2.akm))
            .flatten()
    }
    /// True when the station RSNE advertises MFPC and the AP's RSNE does
    /// too: robust management frames are protected (always for SAE).
    pub fn pmf(&self) -> bool {
        self.sae.is_some()
            || (self.security.is_wpa2() || matches!(self.security, SecurityMode::External { .. }))
                && self.wpa2.pmf
    }
    fn prepare_inner(
        bss: &Bss,
        own: [u8; 6],
        ssid: &[u8],
        security: SecurityMode,
        options: JoinOptions,
        profile: PrepareProfile<'_>,
    ) -> Result<Self, Error> {
        let local = profile.phy;
        let six = profile.six;
        let mld = profile
            .mld
            .map(|local| {
                local.context(
                    own,
                    bss.bssid,
                    &mlo::BasicMultiLink::from_ies(&bss.information_elements)?,
                )
            })
            .transpose()?
            .map(Box::new);
        let band = match six {
            _ if profile.cck14 => (six.is_none()
                && local.is_none()
                && mld.is_none()
                && bss.band == Some(channel::Band::Ghz2)
                && bss.channel == 14)
                .then_some(channel::Band::Ghz2),
            // A 6 GHz plan needs the explicit band and a 6 GHz channel.
            Some(_) if bss.band == Some(channel::Band::Ghz6) => {
                channel::frequency_in(channel::Band::Ghz6, bss.channel).map(|_| channel::Band::Ghz6)
            }
            Some(_) => None,
            // Otherwise a 2.4/5 GHz plan; an explicit band must agree.
            None if bss
                .band
                .is_some_and(|band| Some(band) != channel::band(bss.channel)) =>
            {
                None
            }
            None => channel::band(bss.channel),
        };
        let six_ghz_band = band == Some(channel::Band::Ghz6);
        if !unicast(own)
            || !unicast(bss.bssid)
            || own == bss.bssid
            || band.is_none()
            // A 6 GHz plan has no HT/VHT PHY profile.
            || (six_ghz_band && local.is_some())
            || bss.information_elements.len() > 2048
            || ssid.is_empty()
            || ssid.len() > 32
            || (!bss.ssid.is_empty() && bss.ssid != ssid)
            || bss.capability & 3 != 1
        {
            return Err(Error::InvalidBss);
        }
        if six_ghz_band && !security.is_sae() {
            // 6 GHz security rule (see `prepare_6ghz`).
            return Err(Error::UnsupportedSecurity);
        }
        let mut rate_elements = RateElements {
            allowed: if local.is_some() { SEL_PHY } else { 0 }
                | if six_ghz_band { SEL_HE | SEL_EHT } else { 0 }
                | if security.is_sae() { SEL_SAE_H2E } else { 0 }
                | if options.epd { SEL_EPD } else { 0 },
            ..Default::default()
        };
        let mut rsn = None;
        let mut rsnxe: Option<Vec<u8>> = None;
        let mut wpa = false;
        let mut seen_ssid = false;
        ies(&bss.information_elements, |id, body| {
            if profile.cck14 && forbidden_cck14_phy(id, body) {
                return Err(Error::UnsupportedRates);
            }
            match id {
                0 => {
                    if seen_ssid || body != bss.ssid {
                        return Err(Error::InvalidBss);
                    }
                    seen_ssid = true;
                }
                1 | 50 => {
                    rate_elements.observe(id, body)?;
                }
                48 => {
                    if rsn.is_some() {
                        return Err(Error::InvalidBss);
                    }
                    rsn = Some(RsnIe::decode_body(body).ok_or(Error::InvalidBss)?);
                }
                244 => {
                    if rsnxe.is_some() || body.is_empty() {
                        return Err(Error::InvalidBss);
                    }
                    rsnxe = Some(body.to_vec());
                }
                221 => wpa |= body.starts_with(&[0, 0x50, 0xf2, 1]),
                _ => {}
            }
            Ok(())
        })?;
        let mut rates = rate_elements.rates;
        let basic = rate_elements.basic;
        if profile.cck14 && rates & !15 != 0 {
            return Err(Error::UnsupportedRates);
        }
        // 5 and 6 GHz are OFDM-only (no DSSS/CCK rates).
        if band != Some(channel::Band::Ghz2) {
            if basic & 15 != 0 {
                return Err(Error::UnsupportedRates);
            }
            rates &= !15;
        }
        if !seen_ssid || !rate_elements.supported || rates == 0 || basic == 0 {
            return Err(Error::UnsupportedRates);
        }
        let offered_phy = match local {
            Some(local) if mld.is_some() => phy::Offer::prepare_mld(
                local,
                &bss.information_elements,
                bss.channel,
                rate_elements.selectors,
            )?,
            Some(local) => phy::Offer::prepare(
                local,
                &bss.information_elements,
                bss.channel,
                rate_elements.selectors,
            )?,
            None => None,
        };
        let six_ghz = match six {
            Some(six) if six_ghz_band => {
                let plan = six_ghz::plan(&bss.information_elements, bss.channel, six)?;
                // An EHT membership selector needs negotiated EHT.
                if rate_elements.selectors & SEL_EHT != 0 && plan.eht().is_none() {
                    return Err(Error::UnsupportedRates);
                }
                Some(Box::new(plan))
            }
            _ => None,
        };
        if mld.is_some()
            && offered_phy
                .as_ref()
                .is_none_or(|offer| offer.eht().is_none())
            && six_ghz.as_ref().is_none_or(|plan| plan.eht().is_none())
        {
            return Err(Error::UnsupportedRates);
        }
        // IEEE802.11-2020 9.4.1.4: an EPD-mandatory BSS advertises the EPD
        // capability subfield (bit13); an inconsistent beacon is malformed.
        let epd = rate_elements.selectors & SEL_EPD != 0;
        if epd && bss.capability & CAP_EPD == 0 {
            return Err(Error::InvalidBss);
        }
        let mut sae = None;
        let mut wpa2 = Wpa2Profile::LEGACY;
        let negotiated = match security {
            SecurityMode::Open => {
                if bss.capability & 0x10 != 0 || rsn.is_some() || wpa {
                    return Err(Error::UnsupportedSecurity);
                }
                None
            }
            SecurityMode::External { mfp, privacy } => {
                // ieee80211_mgd_assoc: the supplicant chose AKM and suites
                // from this RSNE (or a WPA element, or none for WEP with
                // NL80211_ATTR_PRIVACY); the owner only needs them
                // installable. mac80211 sends whatever security elements
                // the request carries on any Privacy BSS. An unprotected
                // external association (WPS enrollee) joins an open BSS
                // and sends no Privacy capability of its own.
                if (bss.capability & 0x10 != 0) != privacy {
                    return Err(Error::UnsupportedSecurity);
                }
                wpa2 = Wpa2Profile {
                    akm: 0,
                    mfp: 0,
                    pmf: mfp,
                    ciphers: options.ciphers.unwrap_or(rsn::Ciphers::LEGACY),
                };
                None
            }
            SecurityMode::Wpa2Psk => {
                let rsn = rsn.ok_or(Error::UnsupportedSecurity)?;
                if bss.capability & 0x10 == 0 {
                    return Err(Error::UnsupportedSecurity);
                }
                wpa2 = Wpa2Profile::negotiate(&rsn, options.akms, options.pmf, options.ciphers)?;
                Some(wpa2.rsne(false).encode_body())
            }
            SecurityMode::Wpa3Sae { pwe } => {
                let rsn = rsn.as_ref().ok_or(Error::UnsupportedSecurity)?;
                let join = SaeJoin::negotiate(
                    pwe,
                    bss.capability,
                    rsn,
                    rsnxe.as_deref(),
                    rate_elements.selectors & SEL_SAE_H2E != 0,
                    options.akms,
                    options.ciphers,
                )?;
                if six_ghz_band && !join.h2e() {
                    // SAE on 6 GHz uses hash-to-element only.
                    return Err(Error::UnsupportedSecurity);
                }
                let body = join.station_rsne(None);
                sae = Some(join);
                Some(body)
            }
        };
        if mld.is_some() && (!security.is_rsn() || sae.is_none() && !wpa2.pmf) {
            return Err(Error::UnsupportedSecurity);
        }
        let (management_own, management_peer) = mld.as_ref().map_or((own, bss.bssid), |context| {
            (context.own_mld(), context.peer_mld())
        });
        let mut auth = management(0xb0, management_own, management_peer);
        auth.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
        if let Some(local) = profile.mld {
            auth.extend_from_slice(&local.authentication_element());
        }
        let mut assoc = management(0, management_own, management_peer);
        // ESS, negotiated privacy, and only AP-supported short preamble/slot.
        let optional = if band == Some(channel::Band::Ghz2) {
            0x0420
        } else {
            0x0400
        };
        let capability = 1
            | (bss.capability & optional)
            | if security.is_rsn() { 0x10 } else { 0 }
            | if options.epd { CAP_EPD } else { 0 };
        assoc.extend_from_slice(&capability.to_le_bytes());
        assoc.extend_from_slice(&5u16.to_le_bytes());
        assoc.extend_from_slice(&[0, ssid.len() as u8]);
        assoc.extend_from_slice(ssid);
        let selected: Vec<_> = RATES
            .iter()
            .enumerate()
            .filter_map(|(i, rate)| {
                (rates & (1 << i) != 0)
                    .then_some(*rate | if basic & (1 << i) != 0 { 128 } else { 0 })
            })
            .collect();
        let split = selected.len().min(8);
        assoc.extend_from_slice(&[1, split as u8]);
        assoc.extend_from_slice(&selected[..split]);
        if split < selected.len() {
            assoc.extend_from_slice(&[50, (selected.len() - split) as u8]);
            assoc.extend_from_slice(&selected[split..]);
        }
        if let Some(rsn) = negotiated {
            assoc.extend_from_slice(&[48, rsn.len() as u8]);
            assoc.extend_from_slice(&rsn);
        }
        if let Some(rsnxe) = sae.as_ref().and_then(SaeJoin::station_rsnxe) {
            assoc.extend_from_slice(&[244, rsnxe.len() as u8]);
            assoc.extend_from_slice(&rsnxe);
        }
        if let Some(offer) = offered_phy.as_ref() {
            offer.append_capabilities(&mut assoc);
        }
        if let Some(plan) = six_ghz.as_ref() {
            plan.append_capabilities(&mut assoc);
        }
        if let Some(local) = profile.mld {
            mlo::insert_request_element(&mut assoc, 28, &local.request_element());
        }
        Ok(Self {
            own: management_own,
            peer: management_peer,
            channel: bss.channel,
            security,
            rates,
            basic,
            auth,
            assoc,
            phase: Phase::Prepared,
            phy_enabled: local.is_some(),
            cck14: profile.cck14,
            offered_phy,
            negotiated_phy: None,
            spp_amsdu: false,
            sae,
            epd,
            wpa2,
            six_ghz,
            mld,
            links: Vec::new(),
            mld_local: profile.mld,
            reassociation: false,
        })
    }

    /// The association request is sent as [`reassociation_request`]: accept
    /// the Reassociation Response (subtype 3) instead.
    pub fn expect_reassociation(&mut self) {
        self.reassociation = true;
    }
    pub fn start_authentication(&mut self) -> Result<&[u8], Error> {
        if self.sae.is_some() {
            // SAE uses `start_sae_authentication`; open auth is refused.
            return Err(Error::UnsupportedSecurity);
        }
        if self.phase != Phase::Prepared {
            return Err(Error::Busy);
        }
        self.phase = Phase::AwaitAuthentication;
        Ok(&self.auth)
    }
    fn response(&self, bytes: &[u8], subtype: u8) -> bool {
        bytes.len() >= 24
            && bytes[0] == subtype
            && bytes[1] & 0xc7 == 0
            && bytes[22] & 15 == 0
            && bytes[4..10] == self.own
            && bytes[10..16] == self.peer
            && bytes[16..22] == self.peer
    }
    /// Userspace MLME (`NL80211_CMD_AUTHENTICATE`, mac80211
    /// `ieee80211_mgd_auth`/`ieee80211_mark_sta_auth`): the owner sent
    /// userspace's own authentication frames (Open System, SAE commit and
    /// confirm, FT) and userspace completed that exchange, so the plan runs
    /// no authentication of its own and goes straight to association,
    /// returning the request. Only an Open or `External` plan takes it; the
    /// in-driver PSK and SAE owners (`Wpa2Psk`, `Wpa3Sae`) keep their own
    /// authentication. A multi-link plan is refused (no MLO MLME).
    pub fn authenticated_externally(&mut self) -> Result<&[u8], Error> {
        if !matches!(
            self.security,
            SecurityMode::Open | SecurityMode::External { .. }
        ) || self.sae.is_some()
            || self.mld.is_some()
        {
            return Err(Error::UnsupportedSecurity);
        }
        if self.phase != Phase::Prepared {
            return Err(Error::Busy);
        }
        self.phase = Phase::AwaitAssociation;
        Ok(&self.assoc)
    }
    /// Ignore other peers/subtypes; a matching rejection is terminal.
    pub fn authentication_response(&mut self, bytes: &[u8]) -> Result<Option<&[u8]>, Error> {
        // An SAE plan takes Open System authentication only for a cached
        // PMKSA (`start_pmksa_authentication`).
        if self.phase != Phase::AwaitAuthentication
            || self
                .sae
                .as_ref()
                .is_some_and(|sae| !sae.awaiting_cached_authentication())
        {
            return Err(Error::Busy);
        }
        if !self.response(bytes, 0xb0) {
            return Ok(None);
        }
        if !(30..=4096).contains(&bytes.len()) || bytes[24..28] != [0, 0, 2, 0] {
            self.phase = Phase::Failed;
            return Err(Error::Protocol);
        }
        let status = u16::from_le_bytes([bytes[28], bytes[29]]);
        if status != 0 {
            self.phase = Phase::Failed;
            return Err(Error::Rejected(status));
        }
        if let Some(mld) = self.mld.as_deref() {
            if !mld
                .authentication_body(&bytes[30..])
                .is_ok_and(|body| body.is_empty())
            {
                self.phase = Phase::Failed;
                return Err(Error::Protocol);
            }
        }
        if let Some(sae) = self.sae.as_mut() {
            sae.cached_authentication_done();
        }
        self.phase = Phase::AwaitAssociation;
        Ok(Some(&self.assoc))
    }
    /// Negotiate legacy rates from a successful bound response. The response
    /// can narrow the request's offer but must preserve every beacon basic
    /// rate. New mandatory rates must have been offered. This conservative
    /// legacy profile retains beacon basics even if the response omits flags.
    /// Successful association does not authorize a WPA2 controlled port.
    pub fn association_response(&mut self, bytes: &[u8]) -> Result<Option<u16>, Error> {
        if self.phase != Phase::AwaitAssociation {
            return Err(Error::Busy);
        }
        let subtype = if self.reassociation { 0x30 } else { 0x10 };
        if !self.response(bytes, subtype) {
            return Ok(None);
        }
        if !(30..=2078).contains(&bytes.len()) {
            self.phase = Phase::Failed;
            return Err(Error::Protocol);
        }
        let status = u16::from_le_bytes([bytes[26], bytes[27]]);
        if status != 0 {
            self.phase = Phase::Failed;
            return Err(Error::Rejected(status));
        }
        let capability = u16::from_le_bytes([bytes[24], bytes[25]]);
        if !self.response_capability(capability) {
            self.phase = Phase::Failed;
            return Err(Error::Protocol);
        }
        let raw = u16::from_le_bytes([bytes[28], bytes[29]]);
        let aid = raw & 0x3fff;
        if raw & 0xc000 != 0xc000 || !(1..=2007).contains(&aid) {
            self.phase = Phase::Failed;
            return Err(Error::Protocol);
        }
        let elements = &bytes[30..];
        let outcomes = match self.mld.as_deref() {
            Some(_) if !self.links.is_empty() => match self.affiliated_outcomes(elements) {
                Ok(outcomes) => outcomes,
                Err(error) => {
                    self.phase = Phase::Failed;
                    return Err(error);
                }
            },
            Some(mld) => {
                if mld.response(elements).is_err() {
                    self.phase = Phase::Failed;
                    return Err(Error::Protocol);
                }
                Vec::new()
            }
            None => Vec::new(),
        };
        let (rates, basic, negotiated_phy) = match self.negotiate_response(elements) {
            Ok(value) => value,
            Err(error) => {
                self.phase = Phase::Failed;
                return Err(error);
            }
        };
        // Commit only after all frame, IE and rate checks have passed.
        self.rates = rates;
        self.basic = basic;
        self.negotiated_phy = negotiated_phy;
        self.phase = Phase::Associated { aid };
        self.commit_affiliated(outcomes, aid);
        Ok(Some(aid))
    }
    /// Affiliated-link outcomes of a multiple-link response
    /// (mlme.c ieee80211_assoc_config_link per affiliated link): a non-zero
    /// per-STA status drops only that link; any invalid accepted link fails
    /// the whole association before anything is committed.
    fn affiliated_outcomes(&self, elements: &[u8]) -> Result<Vec<LinkOutcome>, Error> {
        let mld = self.mld.as_deref().ok_or(Error::Protocol)?;
        let requested = self
            .links
            .iter()
            .fold(0u16, |mask, link| mask | 1 << link.link_id());
        let profiles = mld
            .multi_link_response(elements, requested)
            .map_err(|_| Error::Protocol)?;
        let mut outcomes = Vec::with_capacity(profiles.len());
        for response in &profiles {
            let link = self
                .links
                .iter()
                .find(|link| link.link_id() == response.link_id())
                .ok_or(Error::Protocol)?;
            if response.status() != 0 {
                outcomes.push((response.link_id(), response.status(), None));
                continue;
            }
            if response
                .address()
                .is_some_and(|address| address != link.context().peer_link())
                || !link.plan.response_capability(response.capability())
            {
                return Err(Error::Protocol);
            }
            let view = mlo::link_elements(elements, response.elements())?;
            let (rates, basic, negotiated) = link.plan.negotiate_response(&view)?;
            outcomes.push((
                response.link_id(),
                0,
                Some((rates, basic, negotiated, view)),
            ));
        }
        Ok(outcomes)
    }
    fn commit_affiliated(&mut self, outcomes: Vec<LinkOutcome>, aid: u16) {
        for (link_id, status, value) in outcomes {
            if let Some(link) = self.links.iter_mut().find(|link| link.link_id() == link_id) {
                link.status = Some(status);
                match value {
                    Some((rates, basic, negotiated, view)) => {
                        link.response = view;
                        link.plan.rates = rates;
                        link.plan.basic = basic;
                        link.plan.negotiated_phy = negotiated;
                        link.plan.phase = Phase::Associated { aid };
                    }
                    None => link.plan.phase = Phase::Failed,
                }
            }
        }
    }
    /// Per-link statuses of a multiple-link response whose association link
    /// a native owner has already accepted with its own frame/rate checks
    /// (mlme.c ieee80211_assoc_success). Only the affiliated links are
    /// validated and committed; the association link's plan state is not
    /// touched. Returns the accepted further links' Link ID mask. Any
    /// invalid accepted link fails every link, as Linux fails the whole
    /// association.
    pub fn accept_mld_links(&mut self, elements: &[u8], aid: u16) -> Result<u16, Error> {
        if self.links.is_empty()
            || !(1..=2007).contains(&aid)
            || self.links.iter().any(|link| link.status.is_some())
        {
            return Err(Error::Busy);
        }
        let outcomes = match self.affiliated_outcomes(elements) {
            Ok(outcomes) => outcomes,
            Err(error) => {
                for link in &mut self.links {
                    link.plan.phase = Phase::Failed;
                }
                return Err(error);
            }
        };
        self.commit_affiliated(outcomes, aid);
        Ok(self
            .links
            .iter()
            .filter(|link| link.accepted())
            .fold(0, |mask, link| mask | 1 << link.link_id()))
    }
    fn response_capability(&self, capability: u16) -> bool {
        capability & 3 == 1
            && (capability & 0x10 != 0) == self.security.is_rsn()
            && (!self.epd || capability & CAP_EPD != 0)
    }
    /// Rate, 6GHz, RSN and PHY negotiation of one link's response elements,
    /// without committing anything.
    fn negotiate_response(
        &self,
        elements: &[u8],
    ) -> Result<(u16, u16, Option<phy::Negotiated>), Error> {
        let mut response = RateElements {
            allowed: if self.offered_phy.is_some() {
                SEL_PHY
            } else {
                0
            } | if self.sae.as_ref().is_some_and(SaeJoin::h2e) {
                SEL_SAE_H2E
            } else {
                0
            } | if self.epd { SEL_EPD } else { 0 }
                | if self.six_ghz.is_some() {
                    SEL_HE | SEL_EHT
                } else {
                    0
                },
            ..Default::default()
        };
        if let Err(error) = ies(elements, |id, body| {
            if self.cck14 && forbidden_cck14_phy(id, body) {
                return Err(Error::UnsupportedRates);
            }
            response.observe(id, body)
        }) {
            return Err(if error == Error::InvalidBss {
                Error::Protocol
            } else {
                error
            });
        }
        let rates = self.rates & response.rates;
        let basic = self.basic | response.basic;
        if !response.supported
            || rates == 0
            || basic & !rates != 0
            || self.cck14 && response.rates & !15 != 0
        {
            return Err(Error::UnsupportedRates);
        }
        if self.six_ghz.is_some() {
            self.six_ghz_response(elements)?;
        }
        let negotiated_phy = if self.phy_enabled {
            // Validate every relevant element before committing any AID/rate/PHY.
            let result = (|| {
                phy::ApElements::parse(elements)?;
                let mut rsn_seen = false;
                ies(elements, |id, body| {
                    if id == 48 {
                        if rsn_seen || !self.response_rsne_matches(body) {
                            return Err(Error::UnsupportedSecurity);
                        }
                        rsn_seen = true;
                    }
                    Ok(())
                })?;
                self.offered_phy
                    .as_ref()
                    .map(|offer| offer.response(elements, response.selectors))
                    .transpose()
            })();
            result?
        } else {
            None
        };
        Ok((rates, basic, negotiated_phy))
    }
    /// 6 GHz response checks (mac80211 `ieee80211_assoc_config_link`): no
    /// HT/VHT element, exactly one HE Capabilities and HE Operation (an HE
    /// connection whose response lacks them is refused) and an RSNE that
    /// repeats the request's.
    fn six_ghz_response(&self, bytes: &[u8]) -> Result<(), Error> {
        let (mut cap, mut op, mut rsn_seen) = (false, false, false);
        ies(bytes, |id, body| {
            match (id, body.split_first()) {
                (45 | 61 | 191 | 192, _) => return Err(Error::UnsupportedRates),
                (48, _) => {
                    if rsn_seen || !self.response_rsne_matches(body) {
                        return Err(Error::UnsupportedSecurity);
                    }
                    rsn_seen = true;
                }
                (255, Some((&he::EXT_HE_CAPABILITIES, b))) => {
                    if cap {
                        return Err(Error::Protocol);
                    }
                    he::HeCapability::parse(b).map_err(|_| Error::Protocol)?;
                    cap = true;
                }
                (255, Some((&he::EXT_HE_OPERATION, b))) => {
                    if op {
                        return Err(Error::Protocol);
                    }
                    he::HeOperation::parse(b).map_err(|_| Error::Protocol)?;
                    op = true;
                }
                _ => {}
            }
            Ok(())
        })?;
        if !cap || !op {
            return Err(Error::UnsupportedRates);
        }
        Ok(())
    }
    pub fn cancel(&mut self) {
        self.phase = Phase::Failed;
        self.negotiated_phy = None;
        if let Some(sae) = self.sae.as_mut() {
            sae.cancel();
        }
        for link in &mut self.links {
            link.plan.cancel();
            link.status = None;
        }
    }

    /// Before association: the validated request offer. After association:
    /// the negotiated supported/basic bitmaps. Failed replies leave these
    /// unchanged. Bit order is IEEE legacy order (not increasing bit rate):
    /// 1,2,5.5,11,6,9,12,18,24,36,48,54Mbps. Hardware indices stay driver-owned.
    pub fn legacy_rates(&self) -> (u16, u16) {
        (self.rates, self.basic)
    }
    /// The negotiated cipher suites (CCMP-128/BIP-CMAC-128 for an open or
    /// legacy plan).
    pub fn ciphers(&self) -> rsn::Ciphers {
        match &self.sae {
            Some(sae) => sae.ciphers(),
            None => self.wpa2.ciphers,
        }
    }
    pub fn rsn_body(&self) -> Option<Vec<u8>> {
        if let Some(sae) = self.sae.as_ref() {
            return Some(sae.station_rsne(sae.pmkid()));
        }
        if self.security.is_wpa2() {
            Some(self.wpa2.rsne(self.spp_amsdu).encode_body())
        } else {
            None
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "association_external_tests.rs"]
mod external_tests;
#[cfg(any(test, feature = "kernel-test"))]
#[path = "association_tests.rs"]
mod tests;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "association/observe_tests.rs"]
mod observe_tests;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "association/epd_tests.rs"]
mod epd_tests;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "association/akm_tests.rs"]
mod akm_tests;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "association/cck14_tests.rs"]
mod cck14_tests;
