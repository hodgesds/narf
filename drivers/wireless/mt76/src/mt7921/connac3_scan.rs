// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! MT7925 foreground scan wire formats (Linux mt7925/{mcu.c,mcu.h,mac.c}).
use super::rx_drop::Reason;
use super::*;
use crate::mt7921::{association::TxPermission, channel, txrx};

/// mt7925_mac_link_bss_add lets firmware select the radio for the station.
pub(super) const BAND_IDX: u8 = crate::mt7921::regs::MT7925_BAND_AUTO;
pub(super) const EVENT_ID: u8 = 0x0e;
pub(super) const SCAN: Command = Command::Unified { id: 0x16 };

fn tlv(bytes: &mut Vec<u8>, tag: u16, length: usize) -> &mut [u8] {
    let start = bytes.len();
    bytes.resize(start + length, 0);
    bytes[start..start + 2].copy_from_slice(&tag.to_le_bytes());
    bytes[start + 2..start + 4].copy_from_slice(&(length as u16).to_le_bytes());
    &mut bytes[start + 4..]
}

/// The capability elements of the wiphy's sbands that mac80211 puts in a
/// Probe Request (`ieee80211_put_preq_ies_band`): the HT capability of
/// both legacy sbands and the 5 GHz VHT capability, as the netdev reports
/// them (`phy_capabilities`). No HE sband is advertised, so no HE/EHT
/// capability is added (`ieee80211_put_he_cap` / `_eht_cap` need one).
#[derive(Clone, Copy)]
pub(super) struct ProbeCaps {
    pub(super) ht: Option<[u8; 26]>,
    pub(super) vht: Option<[u8; 12]>,
}
impl ProbeCaps {
    pub(super) fn of(info: RadioInfo) -> Self {
        Self {
            ht: info
                .capabilities
                .phy
                .ht
                .then(|| crate::mt7921::vht::ht_capability(info)),
            vht: crate::mt7921::vht::capability(info),
        }
    }
}

/// `ieee80211_ie_split` (net/wireless/util.c `ieee80211_ie_split_ric` with
/// `ieee80211_id_in_list`): the end of the run of elements from `offset`
/// whose IDs are in `ids`; `(255, ext)` names an Element ID Extension.
fn ie_split(ies: &[u8], ids: &[(u8, Option<u8>)], offset: usize) -> usize {
    let mut pos = offset;
    while pos < ies.len() {
        let id = ies[pos];
        let ext = if id == 255 {
            match ies.get(pos + 2) {
                Some(&ext) => Some(ext),
                None => break,
            }
        } else {
            None
        };
        if !ids.contains(&(id, ext)) {
            break;
        }
        // skip_ie; validate_scan_probe_ies already proved the lengths.
        pos += 2 + usize::from(ies.get(pos + 1).copied().unwrap_or(0));
    }
    pos.min(ies.len())
}

/// mac80211 `ieee80211_put_preq_ies_band` for one band of the
/// SINGLE_SCAN_ON_ALL_BANDS hw scan (`ieee80211_prep_hw_scan` passes a
/// chandef without a channel, so no DS Parameter Set), with every sband
/// bitrate requested (nl80211_trigger_scan's default `rates[band]`): the
/// Supported Rates and Extended Supported Rates of the mt76 sband
/// (`mt76_rates`, the 5/6 GHz sbands without the four CCK rates), the
/// capability elements, and the userspace elements spliced in mac80211's
/// order. Linux mt7925 sends only this per-band part:
/// `mt7925_mcu_build_scan_ie_tlv` never sends `common_ies`, the userspace
/// elements left after the before-HE split.
///
/// Without these the firmware's Probe Requests carried no Supported Rates
/// element, which an AP may ignore (hostapd `handle_probe_req`: "without
/// SSID or supported rates element").
fn preq_band_ies(tag: u8, caps: ProbeCaps, ies: &[u8]) -> Vec<u8> {
    // 500 kb/s units of mt76_rates: CCK 1, 2, 5.5, 11, then OFDM.
    const CCK: [u8; 4] = [2, 4, 11, 22];
    const OFDM: [u8; 8] = [12, 18, 24, 36, 48, 72, 96, 108];
    let rates: Vec<u8> = if tag == 1 {
        CCK.iter().chain(OFDM.iter()).copied().collect()
    } else {
        OFDM.to_vec()
    };
    let mut out = Vec::new();
    let element = |out: &mut Vec<u8>, id: u8, body: &[u8]| {
        out.push(id);
        out.push(body.len() as u8);
        out.extend_from_slice(body);
    };
    element(&mut out, 1, &rates[..rates.len().min(8)]);
    // before_extrates: SSID, SUPP_RATES, REQUEST.
    let mut offset = ie_split(ies, &[(0, None), (1, None), (10, None)], 0);
    out.extend_from_slice(&ies[..offset]);
    if rates.len() > 8 {
        element(&mut out, 50, &rates[8..]);
    }
    // before_ht: DS_PARAMS, SUPPORTED_REGULATORY_CLASSES.
    let next = ie_split(ies, &[(3, None), (59, None)], offset);
    out.extend_from_slice(&ies[offset..next]);
    offset = next;
    if tag != 3 {
        if let Some(ht) = caps.ht {
            element(&mut out, 45, &ht);
        }
    }
    // before_vht: BSS_COEX_2040, EXT_CAPABILITY, SSID_LIST, CHANNEL_USAGE,
    // INTERWORKING, MESH_ID.
    let before_vht = [
        (72, None),
        (127, None),
        (84, None),
        (97, None),
        (107, None),
        (114, None),
    ];
    let next = ie_split(ies, &before_vht, offset);
    out.extend_from_slice(&ies[offset..next]);
    offset = next;
    if tag == 2 {
        if let Some(vht) = caps.vht {
            element(&mut out, 191, &vht);
        }
    }
    // before_he: EXT FILS_REQ_PARAMS, AP_CSN.
    let next = ie_split(ies, &[(255, Some(2)), (239, None)], offset);
    out.extend_from_slice(&ies[offset..next]);
    out
}

pub(super) fn request(
    sequence: u8,
    vif: u8,
    channels: &[u8],
    ssids: &[Vec<u8>],
    ies: &[u8],
    random: Option<[u8; 6]>,
    caps: ProbeCaps,
) -> Result<Vec<u8>, Error> {
    validate_channels(sequence, channels)?;
    validate_ssids(ssids)?;
    validate_scan_probe_ies(ies)?;
    if ssids.is_empty() && !ies.is_empty() {
        return Err(Error::Bounds);
    }
    let mut body = vec![sequence | (BAND_IDX << 7), vif, 0, 0];
    let req = tlv(&mut body, 1, 20);
    req[0] = u8::from(!ssids.is_empty());
    req[1] = req[0] * 2;
    req[2] = (1 << 5) | u8::from(random.is_some());

    let list = tlv(&mut body, 10, 368);
    let mut count = 0;
    for ssid in ssids.iter().filter(|ssid| !ssid.is_empty()) {
        let offset = 4 + count * 36;
        list[offset..offset + 4].copy_from_slice(&(ssid.len() as u32).to_le_bytes());
        list[offset + 4..offset + 4 + ssid.len()].copy_from_slice(ssid);
        count += 1;
    }
    list[0] = if count == 0 { 1 } else { 4 };
    list[1] = count as u8;
    tlv(&mut body, 11, 16)[..6].fill(0xff); // wildcard BSSID

    let list = tlv(&mut body, 12, 136);
    list[0] = 4; // explicit channel list
    list[1] = channels.len() as u8;
    let mut bands = [false; 3];
    for (&id, entry) in channels.iter().zip(list[4..].chunks_exact_mut(2)) {
        let (band, number) = channel::from_rx_channel(id).ok_or(Error::Bounds)?;
        let tag = band.scan_tag();
        bands[usize::from(tag - 1)] = true;
        entry.copy_from_slice(&[tag, number]);
    }
    let misc = tlv(&mut body, 14, 12);
    if let Some(address) = random {
        misc[..6].copy_from_slice(&address);
    }
    {
        // mt7925_mcu_build_scan_ie_tlv: one UNI_SCAN_IE per band scanned,
        // each carrying that band's mac80211 Probe Request elements, which
        // ieee80211_prep_hw_scan builds for passive scans as well.
        let band_ies: Vec<(u8, Vec<u8>)> = bands
            .iter()
            .enumerate()
            .filter(|(_, &present)| present)
            .map(|(i, _)| (i as u8 + 1, preq_band_ies(i as u8 + 1, caps, ies)))
            .collect();
        // Linux reserves one shared scan IE budget for all band TLVs.
        if band_ies.iter().map(|(_, ies)| 8 + ies.len()).sum::<usize>()
            > 8 + usize::from(MAX_SCAN_IE_LEN)
        {
            return Err(Error::Bounds);
        }
        for (band, band_ies) in band_ies {
            let ie = tlv(&mut body, 13, 8 + band_ies.len());
            ie[..2].copy_from_slice(&(band_ies.len() as u16).to_le_bytes());
            ie[2] = band;
            ie[4..].copy_from_slice(&band_ies);
        }
    }
    Ok(body)
}

pub(super) fn cancel(sequence: u8, vif: u8) -> [u8; 12] {
    [sequence, vif, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0]
}

/// mt7925_mcu_set_rxfilter, bitmap mode on the primary PHY. While the VIF
/// is unassociated its RX filter must pass beacons from other BSSs.
pub(super) fn beacon_filter(enabled: bool) -> [u8; 72] {
    let mut request = [0; 72];
    request[4..6].copy_from_slice(&12u16.to_le_bytes());
    request[6..8].copy_from_slice(&68u16.to_le_bytes());
    request[8] = 1;
    request[16..20].copy_from_slice(&(1u32 << 11).to_le_bytes()); // DROP_OTHER_BEACON
    request[20] = if enabled { 1 } else { 2 }; // FIF_BIT_SET / FIF_BIT_CLR
    request
}

/// mt7925_configure_filter: use the normal station filter in flag mode.
pub(super) fn station_filter() -> [u8; 72] {
    let mut request = [0; 72];
    request[4..6].copy_from_slice(&12u16.to_le_bytes());
    request[6..8].copy_from_slice(&68u16.to_le_bytes());
    request[12..16].copy_from_slice(&(1u32 << 31).to_le_bytes());
    request
}

/// Caller supplies the same regulatory grant used for the legacy domain.
pub(super) fn domain(channels: &[u8]) -> Vec<u8> {
    let mut body = channels[..8].to_vec();
    tlv(&mut body, 2, channels.len() - 4).copy_from_slice(&channels[8..]);
    body
}

/// One acknowledged SET_POWER_LIMIT batch, up to three 449-rate SKU rows.
/// Apply the host's per-path ceiling to all rates, including HE and EHT.
pub(super) fn power(permission: TxPermission, channels: &[u8], limit: i8, last: bool) -> Vec<u8> {
    let mut body = vec![0u8; 52];
    body[4..6].copy_from_slice(&1u16.to_le_bytes());
    body[12] = channels.len() as u8;
    body[13] = permission.band().unwrap().scan_tag();
    body[14] = u8::from(last);
    body[16..18].copy_from_slice(&permission.country);
    for &channel in channels {
        body.push(channel);
        body.resize(body.len() + 449, limit as u8);
    }
    // mt7925_mcu_rate_txpower_band (Linux 7.2.6 and newer): the TLV
    // includes every channel row and excludes the four-byte UNI prefix.
    let tlv_len = (body.len() - 4) as u16;
    body[6..8].copy_from_slice(&tlv_len.to_le_bytes());
    body
}

/// Linux mt7925_scan_work consumes only the BASIC TLV for foreground scans.
/// The MCU command sequence belongs to the ACK, not the unsolicited event.
pub(super) fn done(body: &[u8], sequence: u8) -> Result<bool, Error> {
    let mut tlvs = body.get(4..).ok_or(Error::MalformedEvent)?;
    let mut basic = None;
    while !tlvs.is_empty() {
        let header = tlvs.get(..4).ok_or(Error::MalformedEvent)?;
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if !(4..=tlvs.len()).contains(&len) {
            return Err(Error::MalformedEvent);
        }
        if header[..2] == [0, 0] {
            // UNI_EVENT_SCAN_DONE_BASIC has eight bytes after its TLV header.
            if len < 12 {
                return Err(Error::MalformedEvent);
            }
            basic = Some((tlvs[4], word(tlvs, 8).ok_or(Error::MalformedEvent)?));
        }
        tlvs = &tlvs[len..];
    }
    let Some((channels, beacons)) = basic.filter(|_| body[0] & 0x7f == sequence) else {
        return Ok(false);
    };
    if crate::mt7921::debug::enabled() {
        use core::fmt::Write;
        let _ = writeln!(crate::platform::Console, "mt7925: scan {sequence} firmware completed {channels} channels, counted {beacons} beacons");
    }
    Ok(true)
}

pub(super) fn observation(packet: &[u8]) -> Option<(&[u8], u8, Option<u32>)> {
    let rx = station_rx(packet)?;
    (rx.ccmp.is_none() && rx.amsdu == 0 && !rx.fragment).then_some((rx.frame, rx.channel, rx.rcpi))
}

/// Decode the native MT7925 descriptor before exposing an MPDU to a station.
/// RX header translation is disabled on its WCID.
pub(super) fn station_rx(packet: &[u8]) -> Option<super::NativeRx<'_>> {
    decode(packet).ok()
}

/// `station_rx`, counting the reason of a rejected descriptor.
pub(super) fn station_rx_counted(packet: &[u8]) -> Option<super::NativeRx<'_>> {
    decode(packet)
        .inspect_err(|reason| super::rx_drop::count(*reason, packet, true))
        .ok()
}

/// Linux mt7925_mac_fill_rx. RXD1 CM/CLM (cipher or key mismatch, e.g. a
/// plaintext Deauthentication or Authentication from a peer whose WCID
/// still holds a key) do not drop the frame: they only withhold
/// RX_FLAG_DECRYPTED, so such a frame has no `ccmp` and needs no group-1
/// packet number. Only a decrypted MPDU must carry its own PN.
fn decode(packet: &[u8]) -> Result<super::NativeRx<'_>, Reason> {
    use Reason::*;
    let r0 = word(packet, 0).ok_or(Descriptor)?;
    if txrx::connac3_rx_packet(r0) != txrx::RxPacket::Normal {
        return Err(Descriptor);
    }
    let packet = packet.get(..(r0 & 0xffff) as usize).ok_or(Descriptor)?;
    let r1 = word(packet, 4).ok_or(Descriptor)?;
    let r2 = word(packet, 8).ok_or(Descriptor)?;
    let r3 = word(packet, 12).ok_or(Descriptor)?;
    let r4 = word(packet, 16).ok_or(Descriptor)?;
    let cipher = ((r2 >> 16) & 31) as u8;
    let fragment = r2 & (1 << 27) != 0;
    let amsdu = (r4 & 3) as u8;
    // MT_RXD2_NORMAL_SEC_MODE != 0 && !(rxd1 & (CLM | CM)).
    let decrypted = cipher != 0 && r1 & (3 << 23) == 0;
    // Sample unicast data descriptors before validation so rejected frames
    // (e.g. a cipher mismatch or translated header) are visible as well.
    if (r3 >> 16) & 3 == 1 && r2 & (1 << 29) == 0 && crate::mt7921::debug::enabled() {
        use core::fmt::Write;
        use core::sync::atomic::{AtomicU32, Ordering};
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        if n < 24 || n.is_power_of_two() {
            let _ = writeln!(crate::platform::PriorityConsole::<7>,
                "mt7925: unicast data RX #{n} rxd1={r1:#010x} rxd2={r2:#010x} rxd3={r3:#010x} amsdu={amsdu}");
        }
    }
    // ICV_ERR / TKIP_MIC_ERR: Linux passes these to monitor only.
    if r1 & (3 << 25) != 0 {
        return Err(IcvMic);
    }
    // HDR_TRANS_ERROR (bit 25) has no meaning on this native path.
    if r2 & ((1 << 7) | txrx::RXD2_NATIVE_ERRORS) != 0 || r3 & (1 << 24) != 0 {
        return Err(RxdError);
    }
    if fragment && amsdu != 0 {
        return Err(Descriptor);
    }
    // AES_CCMP, CCMP_256, GCMP, GCMP_256 are the only ciphers whose
    // hardware decryption this path trusts. The SEC_MODE of a frame the
    // hardware did not decrypt (CM/CLM) is not checked.
    if decrypted && !matches!(cipher, 4 | 10 | 11 | 12) {
        return Err(Cipher);
    }
    let mut offset = 32;
    let group_tid = if r1 & (1 << 19) != 0 {
        let qos = word(packet, offset + 8).ok_or(Descriptor)? >> 16;
        offset += 16;
        Some((qos & 15) as u8)
    } else {
        None
    };
    let mut pn = None;
    if r1 & (1 << 16) != 0 {
        let mut bytes = [0; 8];
        bytes[..6].copy_from_slice(packet.get(offset..offset + 6).ok_or(Descriptor)?);
        pn = Some(u64::from_le_bytes(bytes));
        offset += 16;
    }
    if r1 & (1 << 17) != 0 {
        offset += 16;
    }
    let rcpi = if r1 & (1 << 18) != 0 {
        let value = word(packet, offset + 12).ok_or(Descriptor)?;
        offset += 16;
        Some(value)
    } else {
        None
    };
    if r1 & (1 << 20) != 0 {
        rcpi.ok_or(Descriptor)?;
        offset += 96;
    }
    offset += 2 * ((r2 >> 13) & 7) as usize;
    let frame = packet.get(offset..).ok_or(Descriptor)?;
    let tid = if frame.first().is_some_and(|fc| fc & 0x8c == 0x88) {
        let qos_offset = if frame.get(1).ok_or(Descriptor)? & 3 == 3 {
            30
        } else {
            24
        };
        let native_tid = frame.get(qos_offset).ok_or(Descriptor)? & 15;
        if group_tid.is_some_and(|tid| tid != native_tid) {
            return Err(Descriptor);
        }
        native_tid
    } else {
        0
    };
    let ccmp = if decrypted {
        Some(super::CcmpRx {
            pn: pn.ok_or(MissingPn)?,
            key_id: ((r1 >> 21) & 3) as u8,
            cipher,
        })
    } else {
        None
    };
    Ok(super::NativeRx {
        frame,
        channel: (r3 >> 8) as u8,
        amsdu,
        ampdu: r2 & (1 << 30) == 0,
        wcid: (r1 & 0xfff) as u16,
        tid,
        fragment,
        phy: None,
        rcpi,
        ccmp,
    })
}

/// `enum UNI_SCAN_*` tags of the scheduled scan request.
const UNI_SCAN_SCHED_REQ: u16 = 3;
const UNI_SCAN_SCHED_ENABLE: u16 = 4;
const UNI_SCAN_SSID: u16 = 10;
const UNI_SCAN_CHANNEL: u16 = 12;
const UNI_SCAN_IE: u16 = 13;
const UNI_SCAN_SSID_MATCH_SETS: u16 = 15;
/// `UNI_EVENT_SCAN_DONE_NLO`: a scheduled scan cycle has results.
const UNI_EVENT_SCAN_DONE_NLO: u16 = 3;

/// mt7925_mcu_sched_scan_req: one UNI SCAN_REQ carrying `scan_sched_req`,
/// `scan_ssid_tlv`, `scan_sched_ssid_match_sets` and `scan_chan_info_tlv`,
/// then one `scan_ie_tlv` per band (mt7925_mcu_build_scan_ie_tlv). Unlike
/// the CONNAC2 request it names no random address: SCAN_FUNC_RANDOM_MAC
/// lets the firmware pick one. `probe` holds the wiphy's capabilities and
/// sbands (`[2.4, 5, 6 GHz]`): __ieee80211_request_sched_scan_start builds
/// the Probe Request elements of every sband, with the request's userspace
/// IEs spliced in. WoWLAN net-detect passes none
/// (mt7925_connac_mcu_set_wow_ctrl's empty `ieee80211_scan_ies`).
pub(super) fn sched_request(
    sequence: u8,
    vif: u8,
    config: &narf_wireless::NetDetectConfig,
    channels: &[(channel::Band, u8)],
    probe: Option<(ProbeCaps, [bool; 3])>,
) -> Result<Vec<u8>, Error> {
    use crate::mt7921::wowlan_nlo;
    wowlan_nlo::validate_with(config, wowlan_nlo::SCHED_LIMITS)?;
    validate_scan_probe_ies(&config.probe_ies)?;
    if sequence == 0
        || sequence > 127
        || channels.is_empty()
        || channels.len() > 64
        || channels
            .iter()
            .any(|&(band, number)| channel::frequency_in(band, number).is_none())
    {
        return Err(Error::Bounds);
    }
    let mut body = vec![sequence | (BAND_IDX << 7), vif, 0, 0];
    // version, stop_on_match, intervals_num, scan_func, intervals[10]
    let req = tlv(&mut body, UNI_SCAN_SCHED_REQ, 28);
    req[0] = 1;
    req[2] = config.plans.len() as u8;
    req[3] = u8::from(config.random_mac.is_some()); // SCAN_FUNC_RANDOM_MAC
    for (plan, slot) in config.plans.iter().zip(req[4..].chunks_exact_mut(2)) {
        slot.copy_from_slice(&(plan.interval_secs as u16).to_le_bytes());
    }
    // ssid_type BIT(2): the specified SSIDs and the wildcard SSID.
    let list = tlv(&mut body, UNI_SCAN_SSID, 368);
    list[0] = 1 << 2;
    list[1] = config.probe_ssids.len() as u8;
    for (ssid, entry) in config
        .probe_ssids
        .iter()
        .zip(list[4..].chunks_exact_mut(36))
    {
        entry[..4].copy_from_slice(&(ssid.len() as u32).to_le_bytes());
        entry[4..4 + ssid.len()].copy_from_slice(ssid);
    }
    let sets = tlv(&mut body, UNI_SCAN_SSID_MATCH_SETS, 648);
    sets[0] = config.matches.len() as u8;
    for (one, entry) in config.matches.iter().zip(sets[4..].chunks_exact_mut(40)) {
        entry[..4].copy_from_slice(
            &one.rssi_threshold_dbm
                .unwrap_or(-300) // NL80211_SCAN_RSSI_THOLD_OFF
                .to_le_bytes(),
        );
        entry[4..4 + one.ssid.len()].copy_from_slice(&one.ssid);
        entry[36] = one.ssid.len() as u8;
    }
    // cfg80211 always fills the channel list, so channel_type is 4.
    let list = tlv(&mut body, UNI_SCAN_CHANNEL, 136);
    list[0] = 4;
    list[1] = channels.len() as u8;
    for (&(band, number), entry) in channels.iter().zip(list[4..].chunks_exact_mut(2)) {
        entry.copy_from_slice(&[band.scan_tag(), number]);
    }
    if let Some((caps, bands)) = probe {
        for (i, _) in bands.iter().enumerate().filter(|(_, &present)| present) {
            let tag = i as u8 + 1;
            let ies = preq_band_ies(tag, caps, &config.probe_ies);
            // mt7925_mcu_build_scan_ie_tlv stops at a band whose elements
            // exceed sizeof(struct scan_ie_tlv) + MT76_CONNAC_SCAN_IE_LEN.
            if ies.len() > 8 + usize::from(MAX_SCAN_IE_LEN) {
                break;
            }
            let ie = tlv(&mut body, UNI_SCAN_IE, 8 + ies.len());
            ie[..2].copy_from_slice(&(ies.len() as u16).to_le_bytes());
            ie[2] = tag;
            ie[4..].copy_from_slice(&ies);
        }
    }
    Ok(body)
}

/// mt7925_mcu_sched_scan_enable: `scan_sched_enable.active` is the inverse
/// of `enable`, under a zero sequence and BSS index.
pub(super) fn sched_enable(enable: bool) -> [u8; 12] {
    let mut body = [0; 12];
    body[4..6].copy_from_slice(&UNI_SCAN_SCHED_ENABLE.to_le_bytes());
    body[6..8].copy_from_slice(&8u16.to_le_bytes());
    body[8] = u8::from(!enable);
    body
}

/// mt7925_scan_work: a UNI SCAN_DONE event with the NLO TLV reports a
/// scheduled scan's results (`ieee80211_sched_scan_results`). It carries no
/// request sequence.
pub(super) fn sched_done(body: &[u8]) -> Result<bool, Error> {
    let mut tlvs = body.get(4..).ok_or(Error::MalformedEvent)?;
    let mut nlo = false;
    while !tlvs.is_empty() {
        let header = tlvs.get(..4).ok_or(Error::MalformedEvent)?;
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if !(4..=tlvs.len()).contains(&len) {
            return Err(Error::MalformedEvent);
        }
        nlo |= u16::from_le_bytes([header[0], header[1]]) == UNI_EVENT_SCAN_DONE_NLO;
        tlvs = &tlvs[len..];
    }
    Ok(nlo)
}

#[cfg(feature = "builtin")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn mt7925_station_rx_keeps_key_and_channel_binding() -> TestResult {
        let mut packet = [0; 76]; // eight RXD words, group 1, QoS MPDU
        packet[..4].copy_from_slice(&(0x3801_0000u32 | 76).to_le_bytes());
        packet[4..8].copy_from_slice(&((1u32 << 16) | (2 << 21) | 1).to_le_bytes());
        packet[8..12].copy_from_slice(&(4u32 << 16).to_le_bytes());
        packet[12..16].copy_from_slice(&(6u32 << 8).to_le_bytes());
        packet[32..38].copy_from_slice(&[7, 6, 5, 4, 3, 2]);
        packet[48] = 0x88;
        packet[49] = 0x42;
        packet[72] = 5;
        let Some(rx) = station_rx(&packet) else {
            return TestResult::Fail("valid MT7925 protected data");
        };
        if rx.channel != 6
            || rx.tid != 5
            || rx.wcid != 1
            || rx.frame != &packet[48..]
            || !rx
                .ccmp
                .is_some_and(|key| key.key_id == 2 && key.cipher == 4 && key.pn == 0x020304050607)
            || observation(&packet).is_some()
        {
            return TestResult::Fail("MT7925 key, TID, channel or plaintext admission");
        }
        packet[6] &= !1; // Strip group 1 from a decrypted frame.
        let missing = super::super::rx_drop::total(Reason::MissingPn);
        if station_rx_counted(&packet).is_some()
            || super::super::rx_drop::total(Reason::MissingPn) <= missing
        {
            return TestResult::Fail("missing MT7925 packet number");
        }
        packet[6] |= 1;
        // mt7925_mac_fill_rx: CLM (key mismatch) or CM (cipher mismatch)
        // only withholds RX_FLAG_DECRYPTED; the frame is not dropped.
        for (byte, bit) in [(6, 0x80u8), (7, 1)] {
            let mut mismatched = packet;
            mismatched[byte] |= bit; // RXD1 bit 23 CM, bit 24 CLM
            let Some(rx) = station_rx(&mismatched) else {
                return TestResult::Fail("MT7925 key/cipher mismatch dropped the frame");
            };
            if rx.ccmp.is_some() || rx.tid != 5 || rx.frame != &mismatched[48..] {
                return TestResult::Fail("MT7925 key mismatch was reported as decrypted");
            }
            // Not decrypted, so no group-1 packet number is required.
            mismatched[6] &= !1;
            if station_rx(&mismatched).is_none_or(|rx| rx.ccmp.is_some()) {
                return TestResult::Fail("undecrypted MT7925 frame required a packet number");
            }
        }
        // A decrypted frame under a cipher this path does not trust is
        // dropped; the same SEC_MODE with CM is merely not decrypted.
        packet[10] = 2; // MT_CIPHER_TKIP
        if station_rx(&packet).is_some() {
            return TestResult::Fail("MT7925 TKIP-decrypted frame admitted");
        }
        packet[6] |= 0x80;
        if station_rx(&packet).is_none_or(|rx| rx.ccmp.is_some()) {
            return TestResult::Fail("MT7925 undecrypted frame rejected by its SEC_MODE");
        }
        packet[6] &= !0x80;
        packet[10] = 4;
        packet[7] |= 2; // ICV_ERR
        let icv = super::super::rx_drop::total(Reason::IcvMic);
        if station_rx_counted(&packet).is_some()
            || super::super::rx_drop::total(Reason::IcvMic) <= icv
        {
            return TestResult::Fail("MT7925 ICV error admitted or not counted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7925/station",
        mt7925_station_rx_keeps_key_and_channel_binding
    );

    /// A plaintext Deauthentication from an AP whose WCID still holds the
    /// pairwise key: SEC_MODE = CCMP with RXD1 CM. Linux delivers it
    /// without RX_FLAG_DECRYPTED; it must reach the MLME.
    fn plaintext_deauth(own: [u8; 6], ap: [u8; 6], reason: u16) -> Vec<u8> {
        let mut packet = vec![0; 32 + 26];
        let len = packet.len() as u32;
        packet[..4].copy_from_slice(&(0x3801_0000u32 | len).to_le_bytes());
        packet[4..8].copy_from_slice(&((1u32 << 23) | 1).to_le_bytes()); // CM, WCID 1
        packet[8..12].copy_from_slice(&(4u32 << 16).to_le_bytes()); // SEC_MODE CCMP
        packet[12..16].copy_from_slice(&((6u32 << 8) | (1 << 16)).to_le_bytes());
        packet[32] = 0xc0;
        packet[36..42].copy_from_slice(&own);
        packet[42..48].copy_from_slice(&ap);
        packet[48..54].copy_from_slice(&ap);
        packet[56..58].copy_from_slice(&reason.to_le_bytes());
        packet
    }

    fn mt7925_plaintext_deauth_with_cipher_mismatch_decodes_undecrypted() -> TestResult {
        let own = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ap = [2, 1, 2, 3, 4, 5];
        let packet = plaintext_deauth(own, ap, 7);
        let Some(rx) = station_rx(&packet) else {
            return TestResult::Fail("plaintext MT7925 Deauthentication with CM dropped");
        };
        if rx.ccmp.is_some() || rx.channel != 6 || rx.frame != &packet[32..] || rx.wcid != 1 {
            return TestResult::Fail("plaintext MT7925 Deauthentication decode");
        }
        // The scan/authentication observation path admits it as well.
        if observation(&packet).is_none_or(|(frame, channel, _)| channel != 6 || frame[0] != 0xc0) {
            return TestResult::Fail("plaintext MT7925 management observation");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7925/station",
        mt7925_plaintext_deauth_with_cipher_mismatch_decodes_undecrypted
    );

    fn mt7925_scan_done_selects_sequence_and_validates_complete_tlvs() -> TestResult {
        let mut body = [
            0x85, 0, 0, 0, 2, 0, 4, 0, 0, 0, 12, 0, 2, 0, 0, 0, 0, 0, 0, 0,
        ];
        if done(&body, 5) != Ok(true)
            || done(&body, 4) != Ok(false)
            || done(&body[..8], 5) != Ok(false)
        {
            return TestResult::Fail("foreground completion with preceding channel info");
        }
        body[10] = 0;
        if done(&body, 5) != Err(Error::MalformedEvent) {
            return TestResult::Fail("zero-length scan TLV accepted");
        }
        body[10] = 12;
        if done(&body[..19], 5) != Err(Error::MalformedEvent) {
            return TestResult::Fail("truncated scan-done TLV accepted");
        }
        body[10] = 4;
        if done(&body[..12], 5) != Err(Error::MalformedEvent) {
            return TestResult::Fail("short basic scan-done TLV accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7925/scan",
        mt7925_scan_done_selects_sequence_and_validates_complete_tlvs
    );
}
