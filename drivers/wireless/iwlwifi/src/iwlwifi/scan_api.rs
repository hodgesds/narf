// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! UMAC scan v14..18 and generation-specific receive MPDU envelopes.

use super::boot_context::{put16, put32};
use alloc::{vec, vec::Vec};

pub fn dtim_period(beacon_body: &[u8]) -> u8 {
    let mut ies = beacon_body.get(12..).unwrap_or(&[]);
    while ies.len() >= 2 {
        let len = ies[1] as usize;
        if len > ies.len() - 2 {
            break;
        }
        if ies[0] == 5 && len >= 4 {
            return ies[3].max(1);
        }
        ies = &ies[len + 2..];
    }
    1
}

/// Build a passive scan (including DFS channels without transmitting).
/// Scanning SSIDs is a host-side filter for passive scans.
pub fn passive(version: u8, uid: u32, channels: &[u8]) -> Result<Vec<u8>, &'static str> {
    let channels: Vec<_> = channels
        .iter()
        .map(|&number| {
            super::native_band::Channel::legacy(number).ok_or("invalid legacy scan channel")
        })
        .collect::<Result<_, _>>()?;
    passive_channels(version, uid, &channels)
}

pub(super) fn passive_channels(
    version: u8,
    uid: u32,
    channels: &[super::native_band::Channel],
) -> Result<Vec<u8>, &'static str> {
    base_channels(version, uid, channels, false)
}
/// mld/scan.c `iwl_mld_int_mlo_scan_start`: one request over every usable
/// link's channel. A 6 GHz channel outside a 6 GHz scan is allowed only
/// here and is always FORCE_PASSIVE (`iwl_mld_scan_cmd_set_chan_params`:
/// "The only exception is MLO scan, which has to be passive"), with no
/// 6 GHz general flags: the periodic channel encoding.
pub(super) fn mlo_channels(
    version: u8,
    uid: u32,
    channels: &[super::native_band::Channel],
) -> Result<Vec<u8>, &'static str> {
    base_channels(version, uid, channels, true)
}
fn base_channels(
    version: u8,
    uid: u32,
    channels: &[super::native_band::Channel],
    periodic: bool,
) -> Result<Vec<u8>, &'static str> {
    let capacity = match version {
        14..=17 => 67,
        18 => 68,
        _ => return Err("unsupported scan command version"),
    };
    if channels.is_empty() || channels.len() > capacity {
        return Err("invalid scan channels");
    }
    let six = channels[0].band == super::native_band::Band::Six;
    if !periodic
        && channels
            .iter()
            .any(|channel| (channel.band == super::native_band::Band::Six) != six)
    {
        return Err("6GHz requires its own native scan job");
    }
    // uid/ooc(8), general(36), channel(4+8*N), periodic(12),
    // probe(532+4+20*34+8*4+16*6). See fw/api/scan.h.
    let periodic_at = 48 + capacity * 8;
    let mut out = vec![0; periodic_at + 12 + 1344];
    put32(&mut out, 0, uid);
    put32(&mut out, 4, 6);
    put16(&mut out, 8, (1 << 1) | (1 << 11)); // PASS_ALL | FORCE_PASSIVE
    out[12..14].fill(10); // active dwell (unused)
    put32(&mut out, 36, 6); // scan priority
    out[40..42].fill(110); // passive dwell per LMAC (TU)
    out[45] = channels.len() as u8;
    if six && !periodic {
        out[44] = 1 << 6;
    } // 6G_PSC_NO_FILTER; no firmware SSID filter.
    for (i, &channel) in channels.iter().enumerate() {
        let start = 48 + i * 8;
        // Modern channel flags use PHY_BAND_24=1, PHY_BAND_5=0
        // (opposite the legacy scan v2 band's numbering).
        let band = channel.band as u8;
        let flags = if channel.band == super::native_band::Band::Six
            && (periodic || channel.number % 16 != 5)
        {
            1 << 26
        } else {
            0
        };
        if version < 17 {
            // SCAN_CHANNEL_CONFIG v2: band is the byte after channel.
            out[start + 5] = band;
            put32(&mut out, start, flags);
        } else {
            // v5 moves band into flags and reuses that byte for PSD.
            put32(&mut out, start, (u32::from(band) << 30) | flags);
            // RNR/scan unknown is -128; TPE's no-limit127 is a distinct
            // namespace. Preserve ordinary legacy bytes.
            out[start + 5] = if channel.band == super::native_band::Band::Six {
                128
            } else {
                127
            };
        }
        out[start + 4] = channel.number;
        out[start + 6] = 1; // one iteration
    }
    out[periodic_at + 2] = 1;
    Ok(out)
}

/// Linux scheduled scans carry mixed typed bands but remove non-PSC6GHz
/// channels and force every remaining6GHz channel passive. Only the actual
/// legacy subset may own directed probe bits; no numeric6GHz alias is used.
pub(super) fn periodic_channels(
    version: u8,
    uid: u32,
    channels: &[super::native_band::Channel],
    permitted: &[bool],
    local: [u8; 6],
    ssids: &[Vec<u8>],
) -> Result<Vec<u8>, &'static str> {
    if permitted.len() != channels.len() {
        return Err("periodic native permissions differ from channels");
    }
    let mut out = base_channels(version, uid, channels, true)?;
    let legacy: Vec<_> = channels
        .iter()
        .zip(permitted)
        .filter(|(ch, _)| ch.band != super::native_band::Band::Six)
        .collect();
    if legacy.iter().any(|(_, allowed)| **allowed) {
        let numbers: Vec<_> = legacy.iter().map(|(ch, _)| ch.number).collect();
        let allowed: Vec<_> = legacy.iter().map(|(_, allowed)| **allowed).collect();
        let probes = active(version, uid, &numbers, &allowed, local, ssids)?;
        out[8..44].copy_from_slice(&probes[8..44]);
        let at = 48 + if version == 18 { 68 * 8 } else { 67 * 8 } + 12;
        out[at..].copy_from_slice(&probes[at..]);
        let bitmap = (1u32 << ssids.len().max(1)) - 1;
        for (i, (channel, &allowed)) in channels.iter().zip(permitted).enumerate() {
            if allowed && channel.band != super::native_band::Band::Six {
                let at = 48 + i * 8;
                let flags = u32::from_le_bytes(out[at..at + 4].try_into().unwrap());
                put32(&mut out, at, flags | bitmap);
            }
        }
    }
    Ok(out)
}

/// Directed/wildcard probes only on channels authorized by both the signed
/// host policy and the firmware MCC response. A zero SSID bitmap leaves an
/// individual channel passive. Layout is SCAN_PROBE_PARAMS_API_S_VER_4.
pub fn active(
    version: u8,
    uid: u32,
    channels: &[u8],
    permitted: &[bool],
    local: [u8; 6],
    ssids: &[Vec<u8>],
) -> Result<Vec<u8>, &'static str> {
    if permitted.len() != channels.len()
        || ssids.len() > 20
        || ssids.iter().any(|s| s.len() > 32)
        || local[0] & 1 != 0
        || local == [0; 6]
    {
        return Err("invalid active scan request");
    }
    let mut out = passive(version, uid, channels)?;
    if !permitted.iter().any(|&allowed| allowed) {
        return Ok(out);
    }
    put16(&mut out, 8, 1 << 1); // PASS_ALL, without FORCE_PASSIVE
    out[12..14].fill(30);
    let count = ssids.len().max(1); // empty list means a wildcard probe
    let bitmap = (1u32 << count) - 1;
    for (i, &allowed) in permitted.iter().enumerate() {
        if allowed {
            let offset = 48 + i * 8;
            let flags = u32::from_le_bytes(out[offset..offset + 4].try_into().unwrap());
            put32(&mut out, offset, flags | bitmap);
        }
    }
    let capacity = if version == 18 { 68 } else { 67 };
    let probe = 48 + capacity * 8 + 12;
    let data = probe + 20; // five offset/length segment descriptors
    let mut header = super::frame_api::management(0x40, local, [0xff; 6], 0, &[0, 0]);
    header[1] = 0;
    out[data..data + header.len()].copy_from_slice(&header);
    put16(&mut out, probe + 2, header.len() as u16);
    let rates24 = [
        1, 8, 0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36, 50, 4, 48, 72, 96, 108,
    ];
    let rates5 = [1, 8, 0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108];
    let mut offset = header.len();
    for (segment, bytes) in [(4, rates24.as_slice()), (8, rates5.as_slice())] {
        put16(&mut out, probe + segment, offset as u16);
        put16(&mut out, probe + segment + 2, bytes.len() as u16);
        out[data + offset..data + offset + bytes.len()].copy_from_slice(bytes);
        offset += bytes.len();
    }
    // 6 GHz/common segments stay empty. Firmware substitutes each
    // selected direct_scan SSID into the wildcard IE in the MAC segment.
    for (i, ssid) in ssids.iter().enumerate() {
        let entry = probe + 536 + i * 34;
        out[entry + 1] = ssid.len() as u8;
        out[entry + 2..entry + 2 + ssid.len()].copy_from_slice(ssid);
    }
    Ok(out)
}

#[derive(Debug)]
pub struct Mpdu<'a> {
    pub frame: &'a [u8],
    pub channel: u8,
    /// Copied mac_phy_band[7:6], independent of channel's numeric value.
    pub(super) raw_band: u8,
    /// Actual native MLD firmware link, independent of the AP spec id.
    pub(super) raw_fw_link: u8,
    pub rssi: i8,
    /// The descriptor's raw chain energies (A, B), 0 = no measurement.
    pub energy: [u8; 2],
    pub rate_n_flags: u32,
    pub status: u32,
    pub reorder: u32,
    padding: usize,
    trailer: usize,
    pub amsdu: bool,
    pub amsdu_index: u8,
    pub amsdu_last: bool,
    /// `FH_RSCSR_RADA_EN` of the RX packet: the data path stripped a TKIP
    /// ICV and Michael MIC (or a WEP ICV). Parsers start with it set, as
    /// for every data frame of a station; [`Self::with_packet_flags`]
    /// applies the packet's own word.
    pub rada: bool,
}

/// `FH_RSCSR_RADA_EN` (iwl-trans.h).
pub const FH_RSCSR_RADA_EN: u32 = 1 << 26;

impl<'a> Mpdu<'a> {
    /// Take `rada` from the RX packet's `len_n_flags`.
    pub fn with_packet_flags(mut self, len_n_flags: u32) -> Self {
        self.rada = len_n_flags & FH_RSCSR_RADA_EN != 0;
        self
    }
    /// Firmware padding follows the MAC header and any crypto IV.
    /// The envelope says how many CRC/MIC bytes remain at the tail.
    pub fn body(&self, header_len: usize, crypto_len: usize) -> Option<&'a [u8]> {
        let begin = header_len
            .checked_add(crypto_len)?
            .checked_add(self.padding)?;
        let end = self.frame.len().checked_sub(self.trailer)?;
        self.frame.get(begin..end)
    }
}

/// AX210+ uses the 64-byte v3 envelope. CRC/overrun failures must
/// never enter the 802.11 parser or the network stack.
pub fn mpdu(bytes: &[u8]) -> Option<Mpdu<'_>> {
    mpdu_layout(bytes, 64, 40)
}
/// Pre-AX210 MVM API4 envelope is 48 bytes. Fields before the PHY union
/// are shared, but chain energy/channel live eight bytes earlier.
pub fn mpdu_gen2(bytes: &[u8]) -> Option<Mpdu<'_>> {
    mpdu_layout(bytes, 48, 32)
}
fn mpdu_layout(bytes: &[u8], prefix: usize, energy_offset: usize) -> Option<Mpdu<'_>> {
    if bytes.len() < prefix {
        return None;
    }
    let len = u16::from_le_bytes(bytes[..2].try_into().ok()?) as usize;
    let status = u32::from_le_bytes(bytes[12..16].try_into().ok()?);
    if status & 3 != 3 || len < 10 || len > bytes.len() - prefix {
        return None;
    }
    // Linux `iwl_mvm_rx_rx_mpdu` drops `len < ieee80211_hdrlen(fc)`
    // (mvm/rxmq.c); the 10-octet floor above is only the shortest
    // control header (ACK/CTS). A data/management frame shorter than
    // its own header is malformed and must not reach downstream
    // parsers that index address/sequence/QoS fields.
    if len < ieee80211_hdrlen(&bytes[prefix..prefix + len]) {
        return None;
    }
    let energy_a = bytes[energy_offset];
    let energy_b = bytes[energy_offset + 1];
    let energy = match (energy_a, energy_b) {
        (0, b) => b,
        (a, 0) => a,
        (a, b) => a.min(b),
    };
    Some(Mpdu {
        frame: &bytes[prefix..prefix + len],
        channel: bytes[energy_offset + 2],
        raw_band: bytes[7] >> 6,
        raw_fw_link: bytes[7] & 15,
        rssi: -(energy.min(127) as i8),
        energy: [energy_a, energy_b],
        rate_n_flags: u32::from_le_bytes(bytes[energy_offset - 4..energy_offset].try_into().ok()?),
        status,
        reorder: u32::from_le_bytes(bytes[16..20].try_into().ok()?),
        padding: if bytes[3] & 0x20 != 0 { 2 } else { 0 },
        trailer: ((bytes[2] >> 4) as usize) * 2,
        amsdu: bytes[3] & 0x40 != 0,
        amsdu_index: bytes[4] & 0x7f,
        amsdu_last: bytes[4] & 0x80 != 0,
        rada: true,
    })
}

/// `ieee80211_hdrlen` (Linux `include/linux/ieee80211.h`): header
/// length from frame control alone. Caller guarantees >= 10 octets.
fn ieee80211_hdrlen(frame: &[u8]) -> usize {
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    // IEEE80211_FCTL_FTYPE / _STYPE.
    match (fc >> 2) & 0x3 {
        // Control: ACK (0xD) and CTS (0xC) are 10, the rest 16.
        1 => {
            if matches!((fc >> 4) & 0xf, 0xc | 0xd) {
                10
            } else {
                16
            }
        }
        // Data: 24, +6 for Addr4 (ToDS+FromDS), +2 QoS, +4 HT control
        // (Order bit with QoS).
        2 => {
            24 + if fc & 0x0300 == 0x0300 { 6 } else { 0 }
                + if fc & 0x0080 != 0 {
                    2 + if fc & 0x8000 != 0 { 4 } else { 0 }
                } else {
                    0
                }
        }
        // Management (and reserved, treated as management by Linux's
        // default arm via the 24-octet base).
        _ => 24,
    }
}

/// Add band-specific PHY capabilities to active probe templates. Direct
/// SSID entries are outside the 512-byte packet buffer and stay in place.
pub fn with_phy_capabilities(
    version: u8,
    body: &mut [u8],
    local: super::ht_vht::Local,
) -> Result<(), &'static str> {
    let capacity = match version {
        14..=17 => 67,
        18 => 68,
        _ => return Err("unsupported scan version"),
    };
    let probe = 48 + capacity * 8 + 12;
    if body.len() < probe + 1344 {
        return Err("short scan probe template");
    }
    if u16::from_le_bytes(body[8..10].try_into().unwrap()) & (1 << 11) != 0 {
        return Ok(());
    }
    let mut segments = Vec::new();
    for (descriptor, band) in [(4, 2400), (8, 5000)] {
        let offset = u16::from_le_bytes(
            body[probe + descriptor..probe + descriptor + 2]
                .try_into()
                .unwrap(),
        ) as usize;
        let length = u16::from_le_bytes(
            body[probe + descriptor + 2..probe + descriptor + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        if offset + length > 512 {
            return Err("invalid probe segment");
        }
        let mut bytes = body[probe + 20 + offset..probe + 20 + offset + length].to_vec();
        if let Some(caps) = local.capabilities(band) {
            bytes.extend_from_slice(&[45, 26]);
            bytes.extend_from_slice(&caps.ht);
            if let Some(vht) = caps.vht {
                bytes.extend_from_slice(&[191, 12]);
                bytes.extend_from_slice(&vht);
            }
            if local.he && (band == 2400 || local.vht) {
                let he = super::sc_he::local(local, if band == 2400 { 1 } else { 36 })?
                    .capability_body();
                bytes.extend_from_slice(&[255, he.len() as u8]);
                bytes.extend_from_slice(&he);
            }
        }
        segments.push((descriptor, bytes));
    }
    let mut offset = 26usize;
    for (descriptor, bytes) in segments {
        if offset + bytes.len() > 512 {
            return Err("probe capabilities exceed template");
        }
        put16(body, probe + descriptor, offset as u16);
        put16(body, probe + descriptor + 2, bytes.len() as u16);
        body[probe + 20 + offset..probe + 20 + offset + bytes.len()].copy_from_slice(&bytes);
        offset += bytes.len();
    }
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
mod gen2_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn smoke_iwl_gen2_mpdu_native48_prefix_and_phy_offsets() -> TestResult {
        // Literal RX_MPDU_RES_START_API_S_VER_4: common20 + v1 tail28.
        // PHY union has RSS/filter/rate, then energy A/B and channel.
        let mut bytes = [0; 48 + 36];
        bytes[..5].copy_from_slice(&[36, 0, 0x20, 0x60, 0x83]);
        bytes[12..16].copy_from_slice(&0x12340003u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&0x56789abcu32.to_le_bytes());
        bytes[32..36].copy_from_slice(&[75, 43, 36, 0]);
        // Distinguish from the modern PHY position and catch a reused64 prefix.
        bytes[40..44].copy_from_slice(&[21, 22, 11, 0]);
        bytes[48..].fill(0xab);
        bytes[48..50].copy_from_slice(&[0x88, 2]);
        let Some(mpdu) = mpdu_gen2(&bytes) else {
            return TestResult::Fail("valid48-byte MVM envelope rejected");
        };
        if mpdu.frame != &bytes[48..]
            || mpdu.channel != 36
            || mpdu.rssi != -43
            || mpdu.status != 0x12340003
            || mpdu.reorder != 0x56789abc
            || !mpdu.amsdu
            || mpdu.amsdu_index != 3
            || !mpdu.amsdu_last
            || mpdu.body(26, 0) != Some(&bytes[76..80])
            || mpdu_gen2(&bytes[..47]).is_some()
            || super::mpdu(&bytes).is_some()
        {
            return TestResult::Fail("Gen2 envelope extent/PHY/padding/trailer used modern layout");
        }
        bytes[0..2].copy_from_slice(&37u16.to_le_bytes());
        if mpdu_gen2(&bytes).is_some() {
            return TestResult::Fail("Gen2 MPDU body escaped received extent");
        }
        bytes[0..2].copy_from_slice(&36u16.to_le_bytes());
        bytes[12] &= !1;
        if mpdu_gen2(&bytes).is_some() {
            return TestResult::Fail("Gen2 CRC failure admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/gen2",
        smoke_iwl_gen2_mpdu_native48_prefix_and_phy_offsets
    );
}
