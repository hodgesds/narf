// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IBSS (ad-hoc) protocol rules shared by drivers: cfg80211's
//! `nl80211_join_ibss` / `__cfg80211_join_ibss` parameter contract and
//! mac80211 `ibss.c` (probe-response/beacon construction, BSSID creation,
//! BSS selection, merge and peer admission, inactivity expiry). These are
//! pure codecs and decisions; they grant no radio, beacon or key authority.

use alloc::vec::Vec;

/// `NL80211_IFTYPE_ADHOC`.
pub const IFTYPE_ADHOC: u32 = 1;

/// `IEEE80211_IBSS_MERGE_INTERVAL` (30 s): merge scan / expiry period.
pub const MERGE_INTERVAL_MS: u64 = 30_000;
/// `IEEE80211_IBSS_INACTIVITY_LIMIT` (60 s).
pub const INACTIVITY_LIMIT_MS: u64 = 60_000;
/// `IEEE80211_IBSS_RSN_INACTIVITY_LIMIT` (10 s), for unauthorized peers.
pub const RSN_INACTIVITY_LIMIT_MS: u64 = 10_000;
/// `IEEE80211_IBSS_MAX_STA_ENTRIES`.
pub const MAX_STA_ENTRIES: usize = 128;

/// `WLAN_CAPABILITY_IBSS` / `WLAN_CAPABILITY_PRIVACY`.
pub const CAPABILITY_IBSS: u16 = 1 << 1;
pub const CAPABILITY_PRIVACY: u16 = 1 << 4;

/// cfg80211 `struct cfg80211_ibss_params`, as `nl80211_join_ibss` decodes
/// it. Rates are 802.11 Supported Rates octets (500 kbps units, no basic
/// flag); [`IbssParams::basic_rates`] is already defaulted to the band's
/// mandatory set when the request carried none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IbssParams {
    pub ssid: Vec<u8>,
    /// `NL80211_ATTR_MAC`: a fixed BSSID (never merged away from).
    pub bssid: Option<[u8; 6]>,
    pub frequency_mhz: u32,
    /// `enum nl80211_chan_width` (0 = 20 MHz no-HT).
    pub channel_width: u32,
    pub center_freq1_mhz: u32,
    /// `NL80211_ATTR_FREQ_FIXED`: never leave the channel to merge.
    pub channel_fixed: bool,
    pub beacon_interval: u16,
    /// `NL80211_ATTR_IE`: appended to the beacon and probe response.
    pub ie: Vec<u8>,
    pub privacy: bool,
    pub basic_rates: Vec<u8>,
    /// `NL80211_ATTR_MCAST_RATE` (100 kbps units), when given.
    pub mcast_rate: Option<u32>,
    pub control_port: bool,
    pub control_port_over_nl80211: bool,
    pub userspace_handles_dfs: bool,
}

/// The band's legacy bitrates in 100 kbps units, in iwlwifi/mac80211
/// `sband->bitrates` order (CCK first on 2.4 GHz).
pub fn band_bitrates(frequency_mhz: u32) -> &'static [u16] {
    const TWO: [u16; 12] = [10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540];
    const OFDM: [u16; 8] = [60, 90, 120, 180, 240, 360, 480, 540];
    if (2400..2500).contains(&frequency_mhz) {
        &TWO
    } else {
        &OFDM
    }
}

/// `__cfg80211_join_ibss` default: with no explicit basic rates, the
/// mandatory 802.11b set on 2.4 GHz (1/2/5.5/11 Mbps) or 802.11a set on
/// 5/6 GHz (6/12/24 Mbps), as Supported Rates octets.
pub fn mandatory_basic_rates(frequency_mhz: u32) -> Vec<u8> {
    if (2400..2500).contains(&frequency_mhz) {
        alloc::vec![2, 4, 11, 22]
    } else {
        alloc::vec![12, 24, 48]
    }
}

/// `ieee80211_get_ratemask`: every requested rate (500 kbps units, basic
/// flag ignored) must be one of the band's bitrates; 1..=32 entries.
pub fn validate_rates(frequency_mhz: u32, rates: &[u8]) -> Option<Vec<u8>> {
    if rates.is_empty() || rates.len() > 32 {
        return None;
    }
    let band = band_bitrates(frequency_mhz);
    let mut out = Vec::new();
    for &rate in rates {
        let kbps100 = u16::from(rate & 0x7f) * 5;
        if !band.contains(&kbps100) {
            return None;
        }
        if !out.contains(&(rate & 0x7f)) {
            out.push(rate & 0x7f);
        }
    }
    Some(out)
}

/// `nl80211_parse_mcast_rate`: a legacy bitrate (100 kbps) of the band.
pub fn validate_mcast_rate(frequency_mhz: u32, rate: u32) -> bool {
    u16::try_from(rate).is_ok_and(|rate| band_bitrates(frequency_mhz).contains(&rate))
}

/// `cfg80211_validate_beacon_int` for a lone interface.
pub fn beacon_interval_valid(interval: u32) -> bool {
    (10..=10000).contains(&interval)
}

/// `ieee80211_sta_create_ibss`: a random, locally administered, unicast
/// BSSID mixed with the own address.
pub fn create_bssid(own: [u8; 6], random: [u8; 6]) -> [u8; 6] {
    let mut bssid = [0; 6];
    for i in 0..6 {
        bssid[i] = random[i] ^ own[i];
    }
    bssid[0] &= !1;
    bssid[0] |= 2;
    bssid
}

/// Ordered (channel, octet) Supported Rates for `build_presp`: every band
/// bitrate, with the basic flag on `basic` members.
fn rate_octets(frequency_mhz: u32, basic: &[u8]) -> Vec<u8> {
    band_bitrates(frequency_mhz)
        .iter()
        .map(|&rate| {
            let octet = rate.div_ceil(5) as u8;
            if basic.contains(&octet) {
                octet | 0x80
            } else {
                octet
            }
        })
        .collect()
}

/// The 802.11 channel number of a 2.4/5 GHz centre frequency.
pub fn channel_number(frequency_mhz: u32) -> Option<u8> {
    match frequency_mhz {
        2484 => Some(14),
        2412..=2472 => u8::try_from((frequency_mhz - 2407) / 5).ok(),
        5000..=5895 => u8::try_from((frequency_mhz - 5000) / 5).ok(),
        _ => None,
    }
}

/// The joined (or created) BSS that [`build_presp`] describes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bss {
    pub bssid: [u8; 6],
    pub frequency_mhz: u32,
    pub beacon_interval: u16,
    pub capability: u16,
    /// Basic rates as Supported Rates octets.
    pub basic_rates: Vec<u8>,
    /// Whether this station created the IBSS (`vif->cfg.ibss_creator`).
    pub creator: bool,
}

impl Bss {
    /// `ieee80211_sta_create_ibss`: own capability IBSS (+PRIVACY).
    pub fn create(params: &IbssParams, bssid: [u8; 6]) -> Self {
        Self {
            bssid,
            frequency_mhz: params.frequency_mhz,
            beacon_interval: params.beacon_interval,
            capability: CAPABILITY_IBSS
                | if params.privacy {
                    CAPABILITY_PRIVACY
                } else {
                    0
                },
            basic_rates: params.basic_rates.clone(),
            creator: true,
        }
    }
    /// `ieee80211_sta_join_ibss`: adopt a heard IBSS's BSSID, beacon
    /// interval (at least 10 TU), capability and basic rates (those of the
    /// band's bitrates it marks basic).
    pub fn join(frame: &Frame, frequency_mhz: u32) -> Self {
        let band = band_bitrates(frequency_mhz);
        let basic = frame
            .rates
            .iter()
            .filter(|rate| *rate & 0x80 != 0 && band.contains(&(u16::from(*rate & 0x7f) * 5)))
            .map(|rate| rate & 0x7f)
            .collect();
        Self {
            bssid: frame.bssid,
            frequency_mhz,
            beacon_interval: frame.beacon_interval.max(10),
            capability: frame.capability,
            basic_rates: basic,
            creator: false,
        }
    }
}

/// `ieee80211_ibss_build_presp` for a 20 MHz no-HT IBSS: the probe
/// response that is also the beacon template (`presp`), DA broadcast,
/// TSF zero (firmware stamps beacons), Supported/Extended Rates with the
/// basic flags, DS Parameter Set on 2.4 GHz, IBSS Parameter Set (ATIM 0),
/// the request's extra IEs and the WMM Information element (QoS info 0;
/// iwlwifi has four hardware queues).
pub fn build_presp(own: [u8; 6], ssid: &[u8], bss: &Bss, extra: &[u8]) -> Option<Vec<u8>> {
    if ssid.is_empty() || ssid.len() > 32 {
        return None;
    }
    let mut frame = alloc::vec![0u8; 36];
    frame[0] = 0x50;
    frame[4..10].copy_from_slice(&[0xff; 6]);
    frame[10..16].copy_from_slice(&own);
    frame[16..22].copy_from_slice(&bss.bssid);
    frame[32..34].copy_from_slice(&bss.beacon_interval.to_le_bytes());
    frame[34..36].copy_from_slice(&bss.capability.to_le_bytes());
    frame.push(0);
    frame.push(ssid.len() as u8);
    frame.extend_from_slice(ssid);
    let rates = rate_octets(bss.frequency_mhz, &bss.basic_rates);
    let first = rates.len().min(8);
    frame.push(1);
    frame.push(first as u8);
    frame.extend_from_slice(&rates[..first]);
    if (2400..2500).contains(&bss.frequency_mhz) {
        frame.extend_from_slice(&[3, 1, channel_number(bss.frequency_mhz)?]);
    }
    frame.extend_from_slice(&[6, 2, 0, 0]);
    if rates.len() > 8 {
        frame.push(50);
        frame.push((rates.len() - 8) as u8);
        frame.extend_from_slice(&rates[8..]);
    }
    frame.extend_from_slice(extra);
    // ieee80211_add_wmm_info_ie(pos, 0).
    frame.extend_from_slice(&[221, 7, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00]);
    Some(frame)
}

/// The beacon template: [`build_presp`] with the Beacon subtype.
pub fn beacon_from_presp(presp: &[u8]) -> Vec<u8> {
    let mut beacon = presp.to_vec();
    if let Some(fc) = beacon.first_mut() {
        *fc = 0x80;
    }
    beacon
}

/// A received IBSS Beacon / Probe Response (`ieee80211_rx_mgmt_probe_beacon`
/// with `ieee802_11_parse_elems`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub source: [u8; 6],
    pub bssid: [u8; 6],
    pub timestamp: u64,
    pub beacon_interval: u16,
    pub capability: u16,
    pub ssid: Vec<u8>,
    /// Supported + Extended Supported Rates octets, basic flag kept.
    pub rates: Vec<u8>,
    /// A WMM Information/Parameter element is present (`elems->wmm_info`).
    pub wmm: bool,
    pub ds_channel: Option<u8>,
}

impl Frame {
    pub fn parse(frame: &[u8]) -> Option<Self> {
        if frame.len() < 36 || !matches!(frame[0], 0x80 | 0x50) || frame[1] & 0x03 != 0 {
            return None;
        }
        let mut out = Self {
            source: frame[10..16].try_into().ok()?,
            bssid: frame[16..22].try_into().ok()?,
            timestamp: u64::from_le_bytes(frame[24..32].try_into().ok()?),
            beacon_interval: u16::from_le_bytes([frame[32], frame[33]]),
            capability: u16::from_le_bytes([frame[34], frame[35]]),
            ssid: Vec::new(),
            rates: Vec::new(),
            wmm: false,
            ds_channel: None,
        };
        let mut ssid = None;
        let mut ies = &frame[36..];
        while ies.len() >= 2 {
            let len = usize::from(ies[1]);
            let body = ies.get(2..2 + len)?;
            match ies[0] {
                0 if ssid.is_none() && len <= 32 => ssid = Some(body.to_vec()),
                1 | 50 => out.rates.extend_from_slice(body),
                3 if len == 1 => out.ds_channel = Some(body[0]),
                221 if len >= 5 && body[..4] == [0x00, 0x50, 0xf2, 0x02] && body[4] <= 1 => {
                    out.wmm = true
                }
                _ => {}
            }
            ies = &ies[2 + len..];
        }
        out.ssid = ssid?;
        Some(out)
    }
}

/// `ieee80211_rx_bss_info` merge decision: a heard IBSS with our SSID on an
/// allowed channel, another BSSID and a TSF later than ours (`rx_tsf`, the
/// local TSF at the timestamp field) is joined unless the BSSID is fixed.
pub fn merge_wanted(
    params: &IbssParams,
    current: &Bss,
    frame: &Frame,
    frequency_mhz: u32,
    rx_tsf: u64,
) -> bool {
    frame.capability & CAPABILITY_IBSS != 0
        && !(params.channel_fixed && frequency_mhz != params.frequency_mhz)
        && frame.ssid == params.ssid
        && frame.bssid != current.bssid
        && params.bssid.is_none()
        && frame.timestamp > rx_tsf
}

/// `ieee80211_sta_find_ibss` / `cfg80211_get_bss(.., IEEE80211_BSS_TYPE_IBSS,
/// IEEE80211_PRIVACY(privacy))`: whether a cached IBSS answers the request.
pub fn selectable(params: &IbssParams, frame: &Frame, frequency_mhz: u32) -> bool {
    frame.capability & CAPABILITY_IBSS != 0
        && frame.capability & 1 == 0
        && (frame.capability & CAPABILITY_PRIVACY != 0) == params.privacy
        && frame.ssid == params.ssid
        && params.bssid.is_none_or(|bssid| bssid == frame.bssid)
        && (!params.channel_fixed || frequency_mhz == params.frequency_mhz)
}

/// `ieee80211_sta_get_rates` + `ieee80211_mandatory_rates`: a peer's
/// Supported Rates restricted to the band, with the band's mandatory rates
/// (802.11b on 2.4 GHz, 6/12/24 Mbps on 5/6 GHz) always present.
pub fn peer_rates(frequency_mhz: u32, advertised: &[u8]) -> Vec<u8> {
    let band = band_bitrates(frequency_mhz);
    let mut out = mandatory_basic_rates(frequency_mhz);
    for rate in advertised {
        let octet = rate & 0x7f;
        if band.contains(&(u16::from(octet) * 5)) && !out.contains(&octet) {
            out.push(octet);
        }
    }
    out
}

/// `ieee80211_calculate_rx_timestamp` for a legacy PPDU whose firmware
/// TSF marks the PLCP start (`RX_FLAG_MACTIME_PLCP_START`): add the PHY
/// preamble (20 µs on 5 GHz, 192 µs long CCK otherwise, 96 µs short) and
/// the air time of `offset` octets (+2 SERVICE octets on 5 GHz) at
/// `rate_100kbps`.
pub fn rx_timestamp(
    tsf: u64,
    frequency_mhz: u32,
    short_preamble: bool,
    rate_100kbps: u16,
    offset: u32,
) -> Option<u64> {
    if rate_100kbps == 0 {
        return None;
    }
    let mut ts = tsf;
    let mut offset = offset;
    if !(2400..2500).contains(&frequency_mhz) {
        ts += 20;
        offset += 2;
    } else if short_preamble {
        ts += 96;
    } else {
        ts += 192;
    }
    Some(ts + u64::from(offset) * 8 * 10 / u64::from(rate_100kbps))
}

/// `ieee80211_rx_mgmt_probe_req`: answer a Probe Request only when joined,
/// to a broadcast/own BSSID, with a wildcard or our SSID, and — for a
/// group DA — only if this station sent the last beacon (`tx_last_beacon`).
/// Returns the reply (the presp with DA = the requester).
pub fn probe_reply(
    presp: &[u8],
    bssid: [u8; 6],
    ssid: &[u8],
    request: &[u8],
    tx_last_beacon: bool,
) -> Option<Vec<u8>> {
    if request.len() < 26 || request[0] != 0x40 || request[1] & 0x03 != 0 {
        return None;
    }
    if request[4] & 1 != 0 && !tx_last_beacon {
        return None;
    }
    if request[16..22] != bssid && request[16..22] != [0xff; 6] {
        return None;
    }
    let ies = &request[24..];
    if ies[0] != 0 || 2 + usize::from(ies[1]) > ies.len() {
        return None;
    }
    let requested = &ies[2..2 + usize::from(ies[1])];
    if !requested.is_empty() && requested != ssid {
        return None;
    }
    let mut reply = presp.to_vec();
    reply.get_mut(4..10)?.copy_from_slice(&request[10..16]);
    Some(reply)
}

#[cfg(feature = "kernel-test")]
#[path = "ibss_tests.rs"]
mod tests;
