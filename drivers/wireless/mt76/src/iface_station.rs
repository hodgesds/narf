// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! The station helpers both netdevs share: scan channel plans, scan-result
//! translation, join validation and resolution. Moved verbatim from
//! `iface.rs` so the built-in `Mt76Iface` and the module's station netdev
//! (`iface_module.rs`) run the same code.

use crate::mt7921::firmware_transport::{RadioInfo, ScanBss};
use alloc::vec::Vec;
use narf_wireless::{scan::BssInfo, AssociateRequest, ScanRequest, WirelessError};

/// Ethernet II or 802.3 data of this station that its data path sends. An
/// 802.3 frame (a length in place of the type) needs a body.
pub(crate) fn transmit_admitted(bytes: &[u8], local: [u8; 6]) -> bool {
    (14..=1514).contains(&bytes.len())
        && bytes[6..12] == local
        && (bytes.len() > 14 || u16::from_be_bytes([bytes[12], bytes[13]]) >= 0x600)
        && bytes[12..14] != [0x88, 0x8e]
}

/// `IEEE80211_SCAN_RESULT_EXPIRE` (net/wireless/core.h, 30 * HZ): how long
/// cfg80211 keeps a BSS no later scan has reported.
pub(crate) const SCAN_RESULT_EXPIRE_NS: u64 = 30_000_000_000;
/// The table bound (cfg80211 `bss_entries`, here the nl80211 table size).
const SCAN_TABLE_MAX: usize = 256;

/// When a cached BSS was last reported (cfg80211 `bss->ts`), by the cache
/// key `(bssid, channel, band)`. A cache entry without a stamp counts as
/// reported now.
pub(crate) type ScanStamp = ([u8; 6], u8, bool, u64);

fn scan_key(bss: &ScanBss) -> ([u8; 6], u8, bool) {
    (
        bss.bssid,
        bss.channel,
        crate::mt7921::association::is_six_ghz(bss),
    )
}

/// The driver's copy of cfg80211's BSS table, which `resolve_join` consults
/// for the BSS userspace names: `cfg80211_inform_bss_frame` ->
/// `cfg80211_bss_update` for each result of a completed scan (same BSSID on
/// the same channel is updated in place and re-stamped, a new one added),
/// then `___cfg80211_scan_done` -> `cfg80211_bss_expire`, which drops only
/// entries not reported for `IEEE80211_SCAN_RESULT_EXPIRE` and never the
/// held (connected) BSS. A later scan of other channels therefore keeps the
/// earlier scan's still-fresh results, as nl80211's own table
/// (`nl80211::control::Cache::merge`) already does; replacing the driver
/// cache wholesale made a BSS that GET_SCAN had just reported unknown to
/// the join that followed.
///
/// `beaconed` (the `(bssid, channel)` keys whose own Beacon was received)
/// accumulates the same way and is pruned with the entries it names:
/// cfg80211 keeps a BSS's `beacon_ies` until the BSS itself expires.
pub(crate) fn merge_scan_results(
    cache: &mut Vec<ScanBss>,
    cached_beacons: &mut Vec<([u8; 6], u8)>,
    stamps: &mut Vec<ScanStamp>,
    found: Vec<ScanBss>,
    beaconed: Vec<([u8; 6], u8)>,
    held: Option<[u8; 6]>,
    now: u64,
) {
    // An entry stored without a stamp (e.g. restored by another path)
    // counts as reported now rather than as already expired.
    for bss in cache.iter() {
        let key = scan_key(bss);
        if !stamps.iter().any(|s| (s.0, s.1, s.2) == key) {
            stamps.push((key.0, key.1, key.2, now));
        }
    }
    for bss in found {
        let key = scan_key(&bss);
        match stamps.iter_mut().find(|s| (s.0, s.1, s.2) == key) {
            Some(stamp) => stamp.3 = now,
            None => stamps.push((key.0, key.1, key.2, now)),
        }
        match cache.iter_mut().find(|old| scan_key(old) == key) {
            // cfg80211_update_hidden_bsses: a hidden-SSID Beacon does not
            // replace the SSID a Probe Response revealed.
            Some(old) if bss.ssid.is_empty() && !old.ssid.is_empty() => {}
            Some(old) => *old = bss,
            None => cache.push(bss),
        }
    }
    for key in beaconed {
        if !cached_beacons.contains(&key) {
            cached_beacons.push(key);
        }
    }
    // cfg80211_bss_expire, then cfg80211_bss_expire_oldest past the bound.
    let fresh = |bss: &ScanBss, stamps: &[ScanStamp]| {
        Some(bss.bssid) == held
            || stamps
                .iter()
                .find(|s| (s.0, s.1, s.2) == scan_key(bss))
                .is_none_or(|s| now.saturating_sub(s.3) < SCAN_RESULT_EXPIRE_NS)
    };
    cache.retain(|bss| fresh(bss, stamps));
    while cache.len() > SCAN_TABLE_MAX {
        let oldest = cache
            .iter()
            .enumerate()
            .filter(|(_, bss)| Some(bss.bssid) != held)
            .min_by_key(|(_, bss)| {
                stamps
                    .iter()
                    .find(|s| (s.0, s.1, s.2) == scan_key(bss))
                    .map_or(now, |s| s.3)
            })
            .map(|(index, _)| index);
        let Some(index) = oldest else {
            break;
        };
        cache.remove(index);
    }
    stamps.retain(|s| cache.iter().any(|bss| scan_key(bss) == (s.0, s.1, s.2)));
    cached_beacons.retain(|&(bssid, channel)| {
        cache
            .iter()
            .any(|bss| bss.bssid == bssid && bss.channel == channel && bss.band.is_none())
    });
}

/// Scan channel ids (`channel::rx_channel`: 2.4/5 GHz channel numbers, 6 GHz
/// RXD CH_FREQ values 181..=239). 6 GHz entries come only from 6 GHz
/// frequencies (or, for a default colocated scan, the whole 6 GHz sband):
/// a bare channel number never selects 6 GHz.
pub(crate) fn scan_channels(
    req: &ScanRequest,
    bands: u8,
    six: bool,
) -> Result<Vec<u8>, WirelessError> {
    use crate::mt7921::channel;
    if req.duration_mandatory || req.duration_tu.is_some() {
        return Err(WirelessError::NotSupported);
    }
    if req.colocated_6ghz && !six {
        return Err(WirelessError::NotSupported);
    }
    crate::mt7921::firmware_transport::validate_scan_options(
        crate::mt7921::firmware_transport::ScanOptions {
            extra_ies: &req.extra_ies,
            random_mac: req.random_mac,
        },
    )
    .map_err(|_| WirelessError::InvalidArgs)?;
    if !req.active && !req.extra_ies.is_empty() {
        return Err(WirelessError::InvalidArgs);
    }
    if !req.active && !req.ssids.is_empty()
        || req.ssids.len() > 4
        || req.ssids.iter().any(|ssid| ssid.len() > 32)
    {
        return Err(WirelessError::InvalidArgs);
    }
    let requested = if req.frequencies_mhz.is_empty() {
        req.channels.clone()
    } else {
        let channels = req
            .frequencies_mhz
            .iter()
            .map(|&freq| {
                if let Some((narf_wireless::association::channel::Band::Ghz6, number)) =
                    narf_wireless::association::channel::from_frequency_band(freq)
                {
                    if !six {
                        return Err(WirelessError::NotSupported);
                    }
                    return channel::rx_channel(channel::Band::Ghz6, number)
                        .map(u32::from)
                        .ok_or(WirelessError::NotSupported);
                }
                channel::from_frequency(freq)
                    .map(u32::from)
                    .ok_or(WirelessError::NotSupported)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // The legacy selector names channel numbers, not scan ids.
        let numbers: Vec<u32> = channels
            .iter()
            .filter_map(|&id| {
                channel::from_rx_channel(u8::try_from(id).ok()?).map(|(_, n)| u32::from(n))
            })
            .collect();
        if !req.channels.is_empty()
            && (req.channels.len() != numbers.len()
                || !req.channels.iter().all(|channel| numbers.contains(channel)))
        {
            return Err(WirelessError::InvalidArgs);
        }
        channels
    };
    if requested.is_empty() {
        let mut channels = channel::channels(bands);
        // cfg80211 includes every 6 GHz channel; the colocated plan below
        // narrows them (cfg80211_scan_6ghz). Without the flag a default
        // scan keeps its 2.4/5 GHz profile.
        if req.colocated_6ghz {
            channels.extend(
                channel::channels_6ghz()
                    .filter_map(|number| channel::rx_channel(channel::Band::Ghz6, number)),
            );
        }
        return Ok(channels);
    }
    let mut channels = Vec::new();
    for requested in requested {
        let value = u8::try_from(requested).map_err(|_| WirelessError::InvalidArgs)?;
        let (band, _) = channel::from_rx_channel(value).ok_or(WirelessError::InvalidArgs)?;
        if band != channel::Band::Ghz6 && bands & band.capability() == 0 {
            return Err(WirelessError::NotSupported);
        }
        if band == channel::Band::Ghz6 && req.frequencies_mhz.is_empty() {
            return Err(WirelessError::InvalidArgs);
        }
        if channels.contains(&value) {
            return Err(WirelessError::InvalidArgs);
        }
        channels.push(value);
    }
    Ok(channels)
}

/// A native scan result as cfg80211 reports it.
pub(crate) fn bss_info(bss: &ScanBss) -> BssInfo {
    BssInfo {
        bssid: bss.bssid,
        ssid: bss.ssid.clone(),
        frequency_mhz: scan_frequency(bss).unwrap_or(0),
        channel: u32::from(bss.channel),
        rssi: bss.signal_dbm.unwrap_or(-128),
        security: scan_security(bss),
    }
}

/// A scan result's centre frequency in its own band.
pub(crate) fn scan_frequency(bss: &crate::mt7921::firmware_transport::ScanBss) -> Option<u32> {
    use crate::mt7921::channel;
    if crate::mt7921::association::is_six_ghz(bss) {
        channel::frequency_in(channel::Band::Ghz6, bss.channel)
    } else {
        channel::frequency(bss.channel)
    }
}

/// cfg80211 `cfg80211_scan_6ghz` for the split 6 GHz phase: the colocated
/// APs of the 2.4/5 GHz results' Reduced Neighbor Reports
/// (`parse_colocated_aps`) select the requested 6 GHz channels through the
/// shared `plan_6ghz_scan`. Without `colocated_6ghz` every requested 6 GHz
/// channel is scanned. The result is in scan-id form, deduplicated.
///
/// Linux v7.2 mt7921 programs no per-target fields: `mt76_connac_mcu_hw_scan`
/// sends only the 6 GHz channel list (band 3), and the RNR BSSID table of
/// `mt76_connac_mcu_build_rnr_scan_param` is consumed by mt7925 alone.
pub(crate) fn six_ghz_scan_ids(
    req: &ScanRequest,
    requested: &[u8],
    found: &[crate::mt7921::firmware_transport::ScanBss],
) -> Vec<u8> {
    use crate::mt7921::channel;
    use narf_wireless::association::channel::{from_frequency_band, Band};
    if requested.is_empty() {
        return Vec::new();
    }
    let colocated: Vec<narf_wireless::scan::ColocatedAp> = found
        .iter()
        .filter(|bss| !crate::mt7921::association::is_six_ghz(bss))
        .flat_map(|bss| narf_wireless::scan::parse_colocated_aps(&bss.information_elements))
        .collect();
    let six_request = ScanRequest {
        ssids: req.ssids.clone(),
        frequencies_mhz: requested
            .iter()
            .filter_map(|&id| channel::from_rx_channel(id))
            .filter_map(|(band, number)| channel::frequency_in(band, number))
            .collect(),
        channels: Vec::new(),
        active: req.active,
        random_mac: req.random_mac,
        colocated_6ghz: req.colocated_6ghz,
        duration_tu: None,
        duration_mandatory: false,
        extra_ies: Vec::new(),
    };
    let plan = narf_wireless::scan::plan_6ghz_scan(&six_request, &colocated, None);
    let mut ids = Vec::new();
    for mhz in plan.frequencies_mhz {
        if let Some((Band::Ghz6, number)) = from_frequency_band(mhz) {
            if let Some(id) = channel::rx_channel(channel::Band::Ghz6, number) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
    }
    ids
}

/// Split an active request's 2.4/5 GHz channels into `(probed, passive)`.
///
/// cfg80211 `nl80211_trigger_scan` keeps every channel that is not
/// IEEE80211_CHAN_DISABLED in the request, NO_IR and radar channels
/// included, and mac80211 hands them all to `mt7925_mcu_hw_scan`; the
/// firmware probes only where `mt7925_mcu_set_channel_domain` carries no
/// NO_IR/RADAR flag and listens elsewhere. Here a channel the domain grants
/// transmission on is probed; one it covers only under NO_IR or DFS is
/// scanned passively (the caller runs it as a passive pass under the
/// NO_IR idle domain). Dropping those channels left a world-domain (`00`)
/// radio, every 5 GHz channel NO_IR, scanning 2.4 GHz alone, and refusing
/// an explicit list naming one failed the whole scan.
///
/// A channel no rule allows at all (IEEE80211_CHAN_DISABLED) is skipped
/// from an implicit list and denies an explicit one.
pub(crate) fn active_channels(
    request: &ScanRequest,
    channels: Vec<u8>,
    domain: &narf_wireless::reg::RegulatoryDomain,
) -> Result<(Vec<u8>, Vec<u8>), WirelessError> {
    use crate::mt7921::association::TxPermission;
    let mut probed = Vec::new();
    let mut passive = Vec::new();
    let explicit = !request.channels.is_empty() || !request.frequencies_mhz.is_empty();
    for channel in channels {
        if TxPermission::from_domain(domain, channel).is_some() {
            probed.push(channel);
        } else if TxPermission::from_heard_ap(domain, channel).is_some() {
            passive.push(channel);
        } else if explicit {
            return Err(WirelessError::Denied);
        }
    }
    if probed.is_empty() && passive.is_empty() {
        return Err(WirelessError::Denied);
    }
    Ok((probed, passive))
}

pub(crate) fn scan_security(
    bss: &crate::mt7921::firmware_transport::ScanBss,
) -> narf_wireless::scan::BssSecurity {
    use narf_wireless::{rsn, scan::BssSecurity};
    let mut ies = &bss.information_elements[..];
    let mut wpa = false;
    while ies.len() >= 2 {
        let len = usize::from(ies[1]);
        let Some(value) = ies.get(2..2 + len) else {
            break;
        };
        if ies[0] == 48 {
            if let Some(rsn) = rsn::RsnIe::decode_body(value) {
                return if !rsn.akms.contains(&rsn::Suite::standard(rsn::AKM_PSK))
                    && rsn.akms.contains(&rsn::Suite::standard(rsn::AKM_SAE))
                {
                    BssSecurity::Wpa3
                } else {
                    BssSecurity::Wpa2
                };
            }
        }
        wpa |= ies[0] == 221 && value.starts_with(&[0, 0x50, 0xf2, 1]);
        ies = &ies[2 + len..];
    }
    if wpa {
        BssSecurity::Wpa
    } else if bss.capability & 0x10 != 0 {
        BssSecurity::Wep
    } else {
        BssSecurity::Open
    }
}
/// Request validation shared by the home station, the concurrent
/// P2P-client group netdev (built in) and the module's station; returns
/// whether the target is 6 GHz. Runs before any recovery I/O.
pub(crate) fn validate_join(
    radio: RadioInfo,
    req: &AssociateRequest,
) -> Result<bool, WirelessError> {
    let channel = u8::try_from(req.channel).map_err(|_| WirelessError::InvalidArgs)?;
    // A 6 GHz request is identified by its frequency: channel numbers
    // alone collide with 2.4/5 GHz.
    let six = narf_wireless::association::channel::from_frequency_band(req.frequency_mhz)
        == Some((narf_wireless::association::channel::Band::Ghz6, channel));
    if !six && crate::mt7921::channel::frequency(channel) != Some(req.frequency_mhz) {
        return Err(WirelessError::InvalidArgs);
    }
    if six && !crate::mt7921::six_ghz::qualified(radio) {
        return Err(WirelessError::NotSupported);
    }
    if req.ssid.is_empty() || req.ssid.len() > 32 || req.bssid == [0; 6] || req.bssid[0] & 1 != 0 {
        return Err(WirelessError::InvalidArgs);
    }
    use narf_wireless::association::SmeRsna;
    let rsna = match &req.security {
        narf_wireless::SecurityConfig::Open => SmeRsna::Open,
        // The supplicant's own AKM and PMF selection (PSK-SHA256,
        // ieee80211w=1/2) is what the owner will negotiate.
        narf_wireless::SecurityConfig::Wpa2 { psk } => {
            match crate::mt7921::association::Security::wpa2_from_supplicant(*psk, &req.ie) {
                Some(crate::mt7921::association::Security::Wpa2PskSelected {
                    akm, pmf, ..
                }) => SmeRsna::Wpa2 {
                    akm,
                    mfp: match pmf {
                        narf_wireless::association::Pmf::Disabled => 0,
                        narf_wireless::association::Pmf::Optional => {
                            narf_wireless::rsn::RSN_CAP_MFP_CAPABLE
                        }
                        narf_wireless::association::Pmf::Required => {
                            narf_wireless::rsn::RSN_CAP_MFP_CAPABLE
                                | narf_wireless::rsn::RSN_CAP_MFP_REQUIRED
                        }
                    },
                },
                Some(_) => SmeRsna::Wpa2Psk,
                None => return Err(WirelessError::NotSupported),
            }
        }
        narf_wireless::SecurityConfig::Wpa3 { .. } => SmeRsna::Wpa3Sae,
        _ => return Err(WirelessError::NotSupported),
    };
    narf_wireless::association::validate_sme_ies_for(&req.ie, rsna).map_err(
        |error| match error {
            crate::mt7921::association::Error::InvalidBss => WirelessError::InvalidArgs,
            _ => WirelessError::NotSupported,
        },
    )?;
    Ok(six)
}
/// Resolve the cached scan target and the native security owner, and
/// require a current transmit permission for it.
///
/// `follow_heard_ap` (the infrastructure station only) admits a radar or
/// NO_IR channel when a cached scan received the BSS's own Beacon;
/// the returned flag says whether the grant depends on that.
/// Why a join request names no exact scan-cache entry (the
/// `InvalidArgs` behind `associate: BSS/security resolution failed`): an
/// empty cache (never filled, or dropped by a firmware recovery), an entry
/// for the BSSID whose SSID, channel or band differs, or no entry at all.
struct CachedChannel(Option<u8>);
impl core::fmt::Display for CachedChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(channel) => write!(f, "; the BSSID is cached on channel {channel}"),
            None => Ok(()),
        }
    }
}
#[cold]
#[inline(never)]
fn note_unresolved_join(scan: &[ScanBss], req: &AssociateRequest, six: bool) {
    use core::fmt::Write;
    let bssid = req.bssid;
    let same = scan.iter().find(|entry| entry.bssid == req.bssid);
    let why = match same {
        _ if scan.is_empty() => "the scan cache is empty (never filled, or cleared by recovery)",
        Some(entry) if entry.ssid != req.ssid => "the cached entry has another SSID",
        Some(entry) if u32::from(entry.channel) != req.channel => {
            "the cached entry is on another channel"
        }
        Some(entry) if crate::mt7921::association::is_six_ghz(entry) != six => {
            "the cached entry is in another band"
        }
        Some(_) => "the cached entry does not match",
        None => "the BSSID is not in the scan cache",
    };
    let _ = writeln!(
        crate::platform::Console,
        "mt76: join {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} channel {} unresolved: {why} ({} cached BSSes, {} on channel {}{})",
        bssid[0],
        bssid[1],
        bssid[2],
        bssid[3],
        bssid[4],
        bssid[5],
        req.channel,
        scan.len(),
        scan.iter()
            .filter(|entry| u32::from(entry.channel) == req.channel)
            .count(),
        req.channel,
        // The BSSID's own cached channel, if any ("cached channel 0" used to
        // stand for "no entry at all").
        CachedChannel(same.map(|entry| entry.channel)),
    );
}

pub(crate) fn resolve_join(
    radio: RadioInfo,
    scan: &[ScanBss],
    beaconed: &[([u8; 6], u8)],
    req: &AssociateRequest,
    security: narf_wireless::SecurityConfig,
    six: bool,
    follow_heard_ap: bool,
) -> Result<(ScanBss, crate::mt7921::association::Security, bool), WirelessError> {
    let security = match security {
        narf_wireless::SecurityConfig::Open => crate::mt7921::association::Security::Open,
        narf_wireless::SecurityConfig::Wpa2 { psk } => {
            crate::mt7921::association::Security::wpa2_from_supplicant(psk, &req.ie)
                .ok_or(WirelessError::NotSupported)?
        }
        // WPA3-Personal: the driver runs SAE (sae_pwe=2) and PMF itself.
        narf_wireless::SecurityConfig::Wpa3 { password } => {
            crate::mt7921::association::Security::Wpa3Sae {
                password: crate::mt7921::association::SaePassword::new(&password)
                    .ok_or(WirelessError::InvalidArgs)?,
            }
        }
        // No external-supplicant mode: mt7921's firmware path runs the
        // handshake from the PMK (nl80211 never builds this for it).
        narf_wireless::SecurityConfig::External(_) => return Err(WirelessError::NotSupported),
    };
    let bss = scan
        .iter()
        .find(|b| {
            b.bssid == req.bssid
                && b.ssid == req.ssid
                && u32::from(b.channel) == req.channel
                && crate::mt7921::association::is_six_ghz(b) == six
        })
        .cloned()
        .ok_or_else(|| {
            note_unresolved_join(scan, req, six);
            WirelessError::InvalidArgs
        })?;

    let domain = crate::platform::reg_db::ensure_domain().map_err(|_| WirelessError::Denied)?;
    let heard = follow_heard_ap && !six && beaconed.contains(&(bss.bssid, bss.channel));
    let grant = if six {
        crate::mt7921::association::TxPermission::from_ap(&domain, radio, &bss)
    } else if heard {
        crate::mt7921::association::TxPermission::from_heard_ap(&domain, bss.channel)
    } else {
        crate::mt7921::association::TxPermission::from_domain(&domain, bss.channel)
    }
    .ok_or(WirelessError::Denied)?;

    Ok((bss, security, grant.follows_heard_ap()))
}

/// Legacy 20 MHz channels on firmware-reported bands (the wiphy's sbands).
pub(crate) fn bands(radio: RadioInfo) -> Vec<narf_wireless::iface::WirelessBand> {
    use narf_wireless::iface::WirelessBand;
    let mut bands = Vec::new();
    if radio.capabilities.phy.bands & 1 != 0 {
        bands.push(WirelessBand {
            freq_mhz: 2400,
            channels: (1..=11).collect(),
        });
    }
    if radio.capabilities.phy.bands & 2 != 0 {
        bands.push(WirelessBand {
            freq_mhz: 5000,
            channels: crate::mt7921::channel::CHANNELS_5GHZ
                .into_iter()
                .map(u32::from)
                .collect(),
        });
    }
    // mt7921_set_stream_he_caps: the 6 GHz sband exists only with
    // MT_NIC_CAP_6G (and inside has_5ghz).
    if crate::mt7921::six_ghz::qualified(radio) {
        bands.push(WirelessBand {
            freq_mhz: 6000,
            channels: crate::mt7921::channel::channels_6ghz()
                .map(u32::from)
                .collect(),
        });
    }
    bands
}

/// The cipher suites the station owner installs (the built-in wiphy's).
pub(crate) const CIPHER_SUITES: &[u32] = &[
    narf_wireless::CIPHER_SUITE_CCMP,
    narf_wireless::CIPHER_SUITE_CCMP_256,
    narf_wireless::CIPHER_SUITE_GCMP,
    narf_wireless::CIPHER_SUITE_GCMP_256,
    narf_wireless::CIPHER_SUITE_AES_CMAC,
    narf_wireless::CIPHER_SUITE_BIP_CMAC_256,
    narf_wireless::CIPHER_SUITE_BIP_GMAC_128,
    narf_wireless::CIPHER_SUITE_BIP_GMAC_256,
];

/// TDLS setup admission (remainder item 6): both ends must advertise TDLS,
/// the peer must be associated through the AP first, and a channel switch
/// is refused while multiple MLO links are active because the second-link
/// SME does not own that transition yet.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mt76TdlsInput {
    /// peer associated.
    pub peer_associated: bool,
    /// local tdls capable.
    pub local_tdls_capable: bool,
    /// peer tdls capable.
    pub peer_tdls_capable: bool,
    /// channel switch.
    pub channel_switch: bool,
    /// active links.
    pub active_links: u32,
}

/// Outcome of the TDLS peer setup admission core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mt76TdlsDecision {
    /// SetupTdls.
    SetupTdls,
    /// RefuseCapability.
    RefuseCapability,
    /// RefusePeer.
    RefusePeer,
    /// RefuseMloSwitch.
    RefuseMloSwitch,
}

/// Decide the mt76 tdls outcome. Rules are ordered: the first matching
/// guard wins, so refusal and deferral states take precedence over the
/// admitting outcome.
#[allow(dead_code)]
pub fn decide_mt76_tdls(input: Mt76TdlsInput) -> Mt76TdlsDecision {
    if !input.local_tdls_capable || !input.peer_tdls_capable {
        return Mt76TdlsDecision::RefuseCapability;
    }
    if !input.peer_associated {
        return Mt76TdlsDecision::RefusePeer;
    }
    if input.channel_switch && input.active_links > 1 {
        return Mt76TdlsDecision::RefuseMloSwitch;
    }
    Mt76TdlsDecision::SetupTdls
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn mt76_tdls_decision_code(decision: Mt76TdlsDecision) -> u32 {
    match decision {
        Mt76TdlsDecision::SetupTdls => 0,
        Mt76TdlsDecision::RefuseCapability => 1,
        Mt76TdlsDecision::RefusePeer => 2,
        Mt76TdlsDecision::RefuseMloSwitch => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn mt76_tdls_is_refusal(decision: Mt76TdlsDecision) -> bool {
    matches!(
        decision,
        Mt76TdlsDecision::RefuseCapability
            | Mt76TdlsDecision::RefusePeer
            | Mt76TdlsDecision::RefuseMloSwitch
    )
}

#[cfg(test)]
mod mt76_tdls_wave3700_tests {
    use super::*;

    #[test]
    fn mt76_tdls_decision_table() {
        assert_eq!(
            decide_mt76_tdls(Mt76TdlsInput {
                peer_associated: true,
                local_tdls_capable: true,
                peer_tdls_capable: false,
                channel_switch: false,
                active_links: 1
            }),
            Mt76TdlsDecision::RefuseCapability
        );
        assert_eq!(
            decide_mt76_tdls(Mt76TdlsInput {
                peer_associated: false,
                local_tdls_capable: true,
                peer_tdls_capable: true,
                channel_switch: false,
                active_links: 1
            }),
            Mt76TdlsDecision::RefusePeer
        );
        assert_eq!(
            decide_mt76_tdls(Mt76TdlsInput {
                peer_associated: true,
                local_tdls_capable: true,
                peer_tdls_capable: true,
                channel_switch: true,
                active_links: 2
            }),
            Mt76TdlsDecision::RefuseMloSwitch
        );
        assert_eq!(
            decide_mt76_tdls(Mt76TdlsInput {
                peer_associated: true,
                local_tdls_capable: true,
                peer_tdls_capable: true,
                channel_switch: true,
                active_links: 1
            }),
            Mt76TdlsDecision::SetupTdls
        );
        assert_eq!(mt76_tdls_decision_code(Mt76TdlsDecision::SetupTdls), 0);
        assert!(mt76_tdls_is_refusal(Mt76TdlsDecision::RefuseCapability));
    }
}
