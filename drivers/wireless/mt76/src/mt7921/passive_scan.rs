// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Retained passive and policy-authorized active foreground scan.
//! Reference: Linux ecd997b0189a
//! mt76_connac_mcu.{c,h}, mt7921/{mac,mcu}.c and mt792x.h.
use super::{station::Command, *};
#[path = "associated_scan.rs"]
mod associated;
#[path = "connac3_scan.rs"]
mod connac3;
#[path = "rx_drop.rs"]
pub(super) mod rx_drop;
pub(super) fn occupied_domain(
    info: RadioInfo,
    permission: crate::mt7921::association::TxPermission,
    six: bool,
) -> Result<Vec<u8>, Error> {
    associated::associated_domain(info, permission, None, &[], six)
}
#[path = "wowlan_nlo_station.rs"]
pub(super) mod nlo;
#[path = "sched_scan.rs"]
pub(super) mod sched;

pub use narf_wireless::association::Bss as ScanBss;
/// Linux MT76_CONNAC_SCAN_IE_LEN; the packed v1 request reserves600 bytes.
pub const MAX_SCAN_IE_LEN: u16 = 600;
#[derive(Clone, Copy, Debug, Default)]
pub struct ScanOptions<'a> {
    pub extra_ies: &'a [u8],
    pub random_mac: Option<narf_wireless::ScanRandomMac>,
}
pub fn validate_scan_options(options: ScanOptions<'_>) -> Result<(), Error> {
    validate_scan_probe_ies(options.extra_ies)?;
    if options
        .random_mac
        .is_some_and(|random| random.mask[0] & 1 == 0 || random.addr[0] & 1 != 0)
    {
        return Err(Error::Bounds);
    }
    Ok(())
}

/// Complete opaque Probe Request elements. Firmware owns SSID and legacy
/// rates; probe content cannot grant a native association/PHY/port feature.
pub fn validate_scan_probe_ies(mut bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > usize::from(MAX_SCAN_IE_LEN) {
        return Err(Error::Bounds);
    }
    while !bytes.is_empty() {
        let head = bytes.get(..2).ok_or(Error::Bounds)?;
        let end = 2 + usize::from(head[1]);
        let body = bytes.get(2..end).ok_or(Error::Bounds)?;
        match head[0] {
            0 | 1 | 50 => return Err(Error::Bounds),
            221 if body.len() < 3 => return Err(Error::Bounds),
            255 if body.is_empty() => return Err(Error::Bounds),
            _ => {}
        }
        bytes = &bytes[end..];
    }
    Ok(())
}
/// A completed hardware scan; an empty result is not a fabricated network.
#[derive(Clone, Debug)]
pub struct ScanReport {
    pub bss: Vec<ScanBss>,
    /// `(bssid, channel)` of every result whose own Beacon (not only a
    /// Probe Response) this scan received. Only such a BSS may be followed
    /// onto a radar/NO_IR channel (`TxPermission::from_heard_ap`).
    pub beaconed: Vec<([u8; 6], u8)>,
    pub(super) timings: super::beacon::Timings,
    pub received: u32,
    pub ignored: u32,
    pub truncated: bool,
}

/// The per-scan RX diagnostic (`mt7925: scan RX by band ...`): every packet
/// a foreground scan received, by its RXD band (2.4, 5, 6 GHz, unknown)
/// and outcome (index 0 a result, 1..=5 an [`Ignored`] reason, 6 a valid
/// result on a channel this scan does not cover). Diagnostics only.
pub(super) mod rx_diag {
    use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
    static COUNTS: [[AtomicU32; 7]; 4] = [const { [const { AtomicU32::new(0) }; 7] }; 4];

    pub(in crate::mt7921) fn reset() {
        for row in &COUNTS {
            for count in row {
                count.store(0, Relaxed);
            }
        }
    }
    pub(super) fn count(band: usize, outcome: usize) {
        if let Some(count) = COUNTS.get(band).and_then(|row| row.get(outcome)) {
            count.fetch_add(1, Relaxed);
        }
    }
    /// `[band][outcome]` since the last `reset`.
    pub(in crate::mt7921) fn snapshot() -> [[u32; 7]; 4] {
        core::array::from_fn(|band| core::array::from_fn(|i| COUNTS[band][i].load(Relaxed)))
    }
}

/// The RXD band of a scan packet for `rx_diag`: CONNAC3 RXD3 CH_FREQ
/// (bits 15:8; above 180 is 6 GHz, as mt7925_mac_fill_rx decodes it).
fn diag_band(packet: &[u8], modern: bool) -> usize {
    use super::super::channel::{from_rx_channel, Band};
    let id = if modern {
        word(packet, 12).map(|r3| (r3 >> 8) as u8)
    } else {
        rx_native(packet).map(|rx| rx.channel)
    };
    match id.and_then(from_rx_channel) {
        Some((Band::Ghz2, _)) => 0,
        Some((Band::Ghz5, _)) => 1,
        Some((Band::Ghz6, _)) => 2,
        None => 3,
    }
}

impl ScanReport {
    fn observe(&mut self, packet: &[u8], nss: u8, channels: &[u8], modern: bool) {
        self.received = self.received.saturating_add(1);
        if modern && self.received <= 2 && crate::mt7921::debug::enabled() {
            use core::fmt::Write;
            let words = [0, 4, 8, 12, 16].map(|offset| word(packet, offset).unwrap_or_default());
            let fc = connac3::observation(packet).and_then(|(frame, _, _)| frame.first().copied());
            let _ = writeln!(
                crate::platform::Console,
                "mt7925: scan RXD {words:x?}, frame control {fc:x?}"
            );
        }
        let band = diag_band(packet, modern);
        match scan_observation_why(packet, nss, modern) {
            Ok((bss, beacon)) => {
                if scan_id(&bss).is_some_and(|id| channels.contains(&id)) {
                    rx_diag::count(band, 0);
                    self.record_observation(beacon, bss);
                } else {
                    rx_diag::count(band, 6);
                }
            }
            Err(why) => {
                rx_diag::count(band, why as usize);
                self.ignored = self.ignored.saturating_add(1);
            }
        }
    }

    /// Record `bss` as beaconed when `packet` is its Beacon frame.
    pub(super) fn note_beacon(&mut self, packet: &[u8], bss: &ScanBss) {
        self.note_observation(is_beacon(packet), bss);
    }

    fn note_observation(&mut self, beacon: bool, bss: &ScanBss) {
        if beacon {
            self.timings.record(bss);
        }
        let key = (bss.bssid, bss.channel);
        if bss.band.is_none() && beacon && !self.beaconed.contains(&key) && self.beaconed.len() < 64
        {
            self.beaconed.push(key);
        }
    }

    /// Add or refresh `bss`, received in `packet`; a hidden-SSID Beacon
    /// does not replace a Probe Response's SSID. At most 64 results.
    pub(super) fn record(&mut self, packet: &[u8], bss: ScanBss) {
        self.record_observation(is_beacon(packet), bss);
    }

    fn record_observation(&mut self, beacon: bool, bss: ScanBss) {
        self.note_observation(beacon, &bss);
        if let Some(old) = self.bss.iter_mut().find(|old| {
            old.bssid == bss.bssid && old.channel == bss.channel && old.band == bss.band
        }) {
            if !bss.ssid.is_empty() || old.ssid.is_empty() {
                *old = bss;
            }
        } else if self.bss.len() < 64 {
            self.bss.push(bss);
        } else {
            self.truncated = true;
        }
    }
}

/// A native management RX packet carrying a Beacon (subtype 8).
pub(super) fn is_beacon(packet: &[u8]) -> bool {
    rx_frame(packet).is_some_and(|frame| frame.first() == Some(&0x80))
}

fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

/// Extract the validated 802.11 MPDU slice from a CONNAC2 normal RX packet.
pub fn rx_frame(packet: &[u8]) -> Option<&[u8]> {
    let native = rx_native(packet)?;
    native.ccmp.is_none().then_some(native.frame)
}

pub(super) fn rx_on_channel(packet: &[u8], channel: u8, modern: bool) -> Option<&[u8]> {
    if modern {
        let (frame, received_channel, _) = connac3::observation(packet)?;
        return (received_channel == channel && frame.get(1)? & 0x40 == 0).then_some(frame);
    }
    let native = rx_native(packet)?;
    (native.channel == channel && native.ccmp.is_none()).then_some(native.frame)
}

/// Hardware-stripped CCMP metadata. PN bytes in RX group 1 are little
/// endian, as in Linux mt7921_mac_fill_rx; the key index is in RXD1.
#[derive(Clone, Copy, Debug)]
pub(super) struct CcmpRx {
    pub pn: u64,
    pub key_id: u8,
    /// `MT_RXD1_NORMAL_SEC_MODE` (`enum mt76_cipher_type`): AES_CCMP 4,
    /// CCMP_256 10, GCMP 11, GCMP_256 12. Their PN layout is the same.
    pub cipher: u8,
}

pub(super) struct NativeRx<'a> {
    pub frame: &'a [u8],
    pub ccmp: Option<CcmpRx>,
    pub channel: u8,
    pub amsdu: u8,
    pub ampdu: bool,
    pub wcid: u16,
    pub tid: u8,
    /// RXD2 `MT_RXD2_NORMAL_FRAG`.
    pub fragment: bool,
    /// Optional original P-RXV DW0; absence is not a fabricated PHY rate.
    pub phy: Option<u32>,
    /// The per-chain RCPI word: P-RXV DW1, or group 5's when present
    /// (mt7921_mac_fill_rx). `None` without group 3.
    pub rcpi: Option<u32>,
}

/// The station descriptor decoder of this chip generation: CONNAC3
/// (MT7925) or CONNAC2 (MT7921/MT7922). The RXD1/RXD2 bit layouts differ;
/// a CONNAC2 decode of an MT7925 descriptor rejects every frame.
pub(super) fn station_rx(packet: &[u8], modern: bool) -> Option<NativeRx<'_>> {
    if modern {
        connac3::station_rx(packet)
    } else {
        rx_native_with_amsdu(packet)
    }
}

/// `station_rx` for the station's own receive path: a rejected descriptor
/// is counted in `rx_drop`.
pub(super) fn station_rx_counted(packet: &[u8], modern: bool) -> Option<NativeRx<'_>> {
    if modern {
        connac3::station_rx_counted(packet)
    } else {
        let native = rx_native_with_amsdu(packet);
        if native.is_none() {
            rx_drop::count(rx_drop::Reason::Descriptor, packet, false);
        }
        native
    }
}

pub(super) fn rx_native(packet: &[u8]) -> Option<NativeRx<'_>> {
    let native = rx_native_with_amsdu(packet)?;
    (native.amsdu == 0 && !native.fragment).then_some(native)
}

/// Decode ownership/security metadata without admitting A-MSDU payloads to
/// legacy scan/auth/EAPOL paths. Their callers keep using rx_native above.
pub(super) fn rx_native_with_amsdu(packet: &[u8]) -> Option<NativeRx<'_>> {
    let r0 = word(packet, 0)?;
    let len = (r0 & 0xffff) as usize;
    let normal = crate::mt7921::txrx::rx_packet(r0) == crate::mt7921::txrx::RxPacket::Normal;
    if !normal || len < 24 || len > packet.len() {
        return None;
    }
    let packet = &packet[..len];
    let r1 = word(packet, 4)?;
    let r2 = word(packet, 8)?;
    // CONNAC2 CH_FREQ is bits15:8. Bit16 belongs to ADDR_TYPE/U2M.
    let frequency = (word(packet, 12)? >> 8) & 0xff;
    let channel = u8::try_from(frequency).ok()?;
    // RXD3 CH_FREQ, kept raw: 6 GHz values (181..) decode through
    // mt792x_get_status_freq_info and are compared against rx_channel().
    super::super::channel::from_rx_channel(channel)?;
    let r4 = word(packet, 16)?;
    let cipher = (r1 >> 16) & 0x1f;
    // MT_CIPHER_NONE, AES_CCMP, CCMP_256, GCMP, GCMP_256.
    if !matches!(cipher, 0 | 4 | 10 | 11 | 12)
        || r1 & (0x3f << 23) != 0
        // HDR_TRANS_ERROR (bit 25) has no meaning on this native path.
        || r2 & ((1 << 13) | crate::mt7921::txrx::RXD2_NATIVE_ERRORS) != 0
    {
        return None;
    }
    // MT_RXD2_NORMAL_FRAG: a fragment whose CCMP PN mt7921_mac_fill_rx hands
    // to mac80211 for sequential validation. Only the station defragmenter
    // consumes these; scan/auth/EAPOL paths (rx_native) never see them, and
    // hardware A-MSDU deaggregation of a fragment is not a valid layout.
    let fragment = r2 & (1 << 27) != 0;
    if fragment && word(packet, 16)? & 3 != 0 {
        return None;
    }
    let mut offset = 24usize;
    let mut pn = None;
    let mut phy = None;
    let mut rcpi = None;
    for (flag, size) in [(14, 16), (11, 16), (12, 8)] {
        if r1 & (1 << flag) != 0 {
            let group = packet.get(offset..offset + size)?;
            if flag == 11 {
                let mut bytes = [0u8; 8];
                bytes[..6].copy_from_slice(&group[..6]);
                pn = Some(u64::from_le_bytes(bytes));
            }
            offset += size;
        }
    }
    if r1 & (1 << 13) != 0 {
        phy = Some(word(packet, offset)?);
        rcpi = Some(word(packet, offset + 4)?);
        packet.get(offset..offset + 8)?;
        offset += 8;
        if r1 & (1 << 15) != 0 {
            packet.get(offset..offset + 72)?;
            rcpi = Some(word(packet, offset + 24)?);
            offset += 72;
        }
    } else if r1 & (1 << 15) != 0 {
        return None;
    }
    offset += 2 * ((r2 >> 14) & 3) as usize;
    Some(NativeRx {
        frame: packet.get(offset..)?,
        channel,
        amsdu: (r4 & 3) as u8,
        ampdu: r2 & (1 << 30) == 0, // MT_RXD2_NORMAL_NON_AMPDU.
        wcid: (r1 & 0x3ff) as u16,
        tid: ((r2 >> 16) & 15) as u8,
        fragment,
        phy,
        rcpi,
        ccmp: if cipher != 0 {
            Some(CcmpRx {
                pn: pn?,
                key_id: ((r1 >> 21) & 3) as u8,
                cipher: cipher as u8,
            })
        } else {
            None
        },
    })
}

// Parse only native management RX here. Translated/aggregated/protected data
// cannot become scan results. Every group and padding extent is checked.
pub(super) fn beacon(packet: &[u8], nss: u8) -> Option<ScanBss> {
    scan_observation(packet, nss, false).map(|(bss, _)| bss)
}

fn scan_observation(packet: &[u8], nss: u8, modern: bool) -> Option<(ScanBss, bool)> {
    scan_observation_why(packet, nss, modern).ok()
}

/// Why a scan RX packet became no result (the per-scan diagnostic).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ignored {
    /// The RXD was rejected, or carried a protected/aggregated MPDU.
    Descriptor = 1,
    /// CH_FREQ names no channel.
    Channel = 2,
    /// Not an unfragmented Beacon / Probe Response.
    Frame = 3,
    /// No unicast BSSID, or SA != BSSID.
    Address = 4,
    /// A malformed or missing element (SSID, DS Parameter Set, RSN).
    Elements = 5,
}

pub(super) fn scan_observation_why(
    packet: &[u8],
    nss: u8,
    modern: bool,
) -> Result<(ScanBss, bool), Ignored> {
    use Ignored::*;
    let (frame, id, rcpi) = if modern {
        connac3::observation(packet).ok_or(Descriptor)?
    } else {
        let rx = rx_native(packet).ok_or(Descriptor)?;
        if rx.ccmp.is_some() {
            return Err(Descriptor);
        }
        (rx.frame, rx.channel, rx.rcpi)
    };
    let (band, mut channel) = super::super::channel::from_rx_channel(id).ok_or(Channel)?;
    let mut signal = None;
    if let Some(rcpi) = rcpi {
        for chain in 0..nss.min(2) {
            let value = ((rcpi >> (chain * 8)) & 255) as i16;
            if (1..220).contains(&value) {
                let dbm = (value / 2 - 110) as i8;
                signal = Some(signal.map_or(dbm, |old: i8| old.max(dbm)));
            }
        }
    }
    if frame.len() < 36 {
        return Err(Frame);
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    if !matches!(fc & 0x00ff, 0x0080 | 0x0050) || fc & 0xc700 != 0 {
        return Err(Frame);
    }
    let bssid: [u8; 6] = frame[16..22].try_into().map_err(|_| Frame)?;
    if bssid == [0; 6] || bssid[0] & 1 != 0 || frame[10..16] != bssid {
        return Err(Address);
    }
    let ies = &frame[36..];
    if ies.len() > 2048 {
        return Err(Elements);
    }
    let mut rest = ies;
    let mut ssid = None;
    let mut ds = None;
    while !rest.is_empty() {
        let header = rest.get(..2).ok_or(Elements)?;
        let len = usize::from(header[1]);
        let data = rest.get(2..2 + len).ok_or(Elements)?;
        match header[0] {
            0 => {
                if len > 32 || ssid.is_some() {
                    return Err(Elements);
                }
                ssid = Some(data.to_vec());
            }
            3 => {
                if len != 1 || ds.is_some() {
                    return Err(Elements);
                }
                ds = Some(data[0]);
            }
            48 => {
                narf_wireless::rsn::RsnIe::decode_body(data).ok_or(Elements)?;
            }
            _ => {}
        }
        rest = &rest[2 + len..];
    }
    if let Some(ds) = ds.filter(|&ds| ds != channel) {
        use super::super::channel::Band;
        // cfg80211_get_bss_channel: a 2.4/5 GHz Beacon or Probe Response
        // overheard on another channel names its own in the DS Parameter
        // Set, and the BSS is reported there. An unknown 2.4 GHz channel
        // (beyond the sband's 1..=11) drops the frame; an unknown 5 GHz
        // one keeps the RX channel. 6 GHz geometry is the HE Operation's,
        // so a contradicting DS Parameter Set stays a malformed frame.
        match band {
            Band::Ghz2 | Band::Ghz5 if super::super::channel::band(ds) == Some(band) => {
                channel = ds;
            }
            Band::Ghz5 => {}
            _ => return Err(Elements),
        }
    }
    Ok((
        ScanBss {
            bssid,
            ssid: ssid.ok_or(Elements)?,
            channel,
            band: (band == super::super::channel::Band::Ghz6)
                .then_some(narf_wireless::association::channel::Band::Ghz6),
            signal_dbm: signal,
            capability: u16::from_le_bytes([frame[34], frame[35]]),
            beacon_interval: u16::from_le_bytes([frame[32], frame[33]]),
            information_elements: ies.to_vec(),
        },
        frame[0] == 0x80,
    ))
}

fn validate_channels(sequence: u8, channels: &[u8]) -> Result<(), Error> {
    if sequence == 0
        || sequence > 127
        || channels.is_empty()
        || channels.len() > 64
        || channels
            .iter()
            .any(|ch| super::super::channel::from_rx_channel(*ch).is_none())
        || channels
            .iter()
            .enumerate()
            .any(|(i, ch)| channels[..i].contains(ch))
    {
        return Err(Error::Bounds);
    }
    Ok(())
}

fn validate_ssids(ssids: &[Vec<u8>]) -> Result<(), Error> {
    if ssids.len() > 4 || ssids.iter().any(|ssid| ssid.len() > 32) {
        return Err(Error::Bounds);
    }
    Ok(())
}

pub(super) fn scan_request(sequence: u8, channels: &[u8]) -> Result<Vec<u8>, Error> {
    validate_channels(sequence, channels)?;
    // Packed mt76_connac_hw_scan_req: four SSIDs, 32 channels, 600 IE bytes,
    // version-1 extension containing another 32 channels and six SSIDs.
    let mut body = vec![0u8; 1186];
    body[0] = sequence;
    body[3] = 1; // wildcard; scan_type=PASSIVE, no SSIDs or probes.
    body[6] = 1 << 5; // CONNAC2 split scan.
    body[7] = 1;
    body[158] = 4;
    body[159] = channels.len().min(32) as u8;
    body[826] = channels.len().saturating_sub(32) as u8;
    for (i, channel) in channels.iter().enumerate() {
        let offset = if i < 32 {
            160 + 2 * i
        } else {
            830 + 2 * (i - 32)
        };
        // Scan channel ids are RXD CH_FREQ values (`channel::rx_channel`):
        // 6 GHz entries carry band 3 and the 6 GHz channel number
        // (mt76_connac_mcu_hw_scan, mt76_connac_mcu.c:1820-1832).
        let (band, number) =
            super::super::channel::from_rx_channel(*channel).ok_or(Error::Bounds)?;
        body[offset] = band.scan_tag();
        body[offset + 1] = number;
    }
    body[1110..1116].fill(255);
    Ok(body)
}

/// Linux mt792x_init_wiphy advertises four SSIDs, despite the v1 structure
/// reserving an additional six extension entries. Empty entries request the
/// wildcard probe; nonempty entries use specified-only SSID semantics.
pub(super) fn active_scan_request(
    sequence: u8,
    channels: &[u8],
    ssids: &[Vec<u8>],
) -> Result<Vec<u8>, Error> {
    active_scan_request_with_ies(sequence, channels, ssids, &[])
}
pub(super) fn active_scan_request_with_ies(
    sequence: u8,
    channels: &[u8],
    ssids: &[Vec<u8>],
    extra_ies: &[u8],
) -> Result<Vec<u8>, Error> {
    validate_scan_probe_ies(extra_ies)?;
    validate_ssids(ssids)?;
    if ssids.is_empty() {
        return Err(Error::Bounds);
    }
    let mut body = scan_request(sequence, channels)?;
    body[2] = 1; // ACTIVE
    body[5] = 2; // Two probes per SSID, including wildcard.
    let mut count = 0usize;
    for ssid in ssids.iter().filter(|ssid| !ssid.is_empty()) {
        let offset = 8 + count * 36;
        body[offset..offset + 4].copy_from_slice(&(ssid.len() as u32).to_le_bytes());
        body[offset + 4..offset + 4 + ssid.len()].copy_from_slice(ssid);
        count += 1;
    }
    body[3] = if count == 0 { 1 } else { 4 };
    body[4] = count as u8;
    body[1185] = u8::from(count != 0); // ssid_type_ext: specified-only.
    body[224..226].copy_from_slice(&(extra_ies.len() as u16).to_le_bytes());
    body[226..226 + extra_ies.len()].copy_from_slice(extra_ies);
    Ok(body)
}

struct ActiveScan {
    permissions: Vec<(u8, super::super::association::TxPermission)>,
}

/// The scan channel id (`channel::rx_channel`) of a scan result.
pub(super) fn scan_id(bss: &ScanBss) -> Option<u8> {
    if super::super::association::is_six_ghz(bss) {
        super::super::channel::rx_channel(super::super::channel::Band::Ghz6, bss.channel)
    } else {
        super::super::channel::band(bss.channel).map(|_| bss.channel)
    }
}

/// `mt76_connac_mcu_set_channel_domain` with the 6 GHz sband appended
/// (`n_6ch`, mt76_connac_mcu.c:110-160), every channel NO_IR. Only scans
/// that include 6 GHz channels publish it; others keep `passive_domain`.
pub(super) fn passive_domain_6ghz(info: RadioInfo) -> Vec<u8> {
    let mut domain = passive_domain(info);
    let six: Vec<u8> = super::super::channel::channels_6ghz().collect();
    domain[10] = six.len() as u8;
    for channel in six {
        let mut entry = [0u8; 8];
        entry[..2].copy_from_slice(&u16::from(channel).to_le_bytes());
        entry[4..8].copy_from_slice(&2u32.to_le_bytes()); // Linux NO_IR.
        domain.extend_from_slice(&entry);
    }
    domain
}

pub(super) fn passive_domain(info: RadioInfo) -> Vec<u8> {
    let channels = super::super::channel::channels(info.capabilities.phy.bands);
    let mut domain = vec![0u8; 12 + channels.len() * 8];
    domain[..2].copy_from_slice(b"00");
    domain[4..7].fill(1);
    domain[8] = if info.capabilities.phy.bands & 1 != 0 {
        11
    } else {
        0
    };
    domain[9] = if info.capabilities.phy.bands & 2 != 0 {
        28
    } else {
        0
    };
    for (i, channel) in channels.into_iter().enumerate() {
        domain[12 + i * 8..14 + i * 8].copy_from_slice(&u16::from(channel).to_le_bytes());
        domain[16 + i * 8..20 + i * 8].copy_from_slice(&2u32.to_le_bytes()); // Linux NO_IR.
    }
    domain
}
impl ActiveScan {
    fn prepare(
        domain: &narf_wireless::reg::RegulatoryDomain,
        channels: &[u8],
    ) -> Result<Self, Error> {
        let mut permissions = channels
            .iter()
            .map(|&channel| {
                super::super::association::TxPermission::from_domain(domain, channel)
                    .map(|permission| (channel, permission))
                    .ok_or(Error::Authority)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Source set_rate_txpower programs 2GHz before5GHz regardless of scan
        // channel order. last_msg remains global, set only on the final row.
        permissions.sort_unstable_by_key(|(channel, _)| *channel);
        Ok(Self { permissions })
    }
    fn current(
        &self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        _channels: &[u8],
    ) -> Result<(), Error> {
        for &(channel, old) in &self.permissions {
            let new = super::super::association::TxPermission::from_domain(domain, channel)
                .ok_or(Error::Authority)?;
            if old.country != new.country || new.power_dbm < old.power_dbm {
                return Err(Error::Authority);
            }
        }
        Ok(())
    }
    fn domain(&self, channels: &[u8]) -> Vec<u8> {
        let mut domain = vec![0; 12 + channels.len() * 8];
        domain[..2].copy_from_slice(&self.permissions[0].1.country);
        domain[4..7].fill(1); // Legacy20.
        let mut index = 0;
        for band in [
            super::super::channel::Band::Ghz2,
            super::super::channel::Band::Ghz5,
        ] {
            for &channel in channels
                .iter()
                .filter(|&&ch| super::super::channel::band(ch) == Some(band))
            {
                domain[7 + usize::from(band.scan_tag())] += 1;
                domain[12 + index * 8..14 + index * 8]
                    .copy_from_slice(&u16::from(channel).to_le_bytes());
                index += 1;
            }
        }
        domain
    }
}

/// Unassociated station `BSS_INFO_UPDATE` basic TLV. `active = false` is the
/// first half of `mt76_connac_mcu_uni_add_dev(.., enable = false)`.
pub(super) fn station_bss_record(active: bool) -> [u8; 36] {
    station_bss_record_on(crate::mt7921::vif_slots::Vif::HOME, active)
}
/// `station_bss_record` for the station vif `vif`: Linux
/// `mt76_connac_mcu_uni_add_dev` stamps `bss_idx = mvif->idx`,
/// `omac_idx`/`hw_bss_idx = omac_idx`, `wmm_idx` and the vif's own BMC
/// WCID (`mt7921_add_interface`: 19 - idx). HOME is the historical record.
pub(super) fn station_bss_record_on(vif: crate::mt7921::vif_slots::Vif, active: bool) -> [u8; 36] {
    let mut bss = [0u8; 36];
    bss[0] = vif.index();
    bss[6..8].copy_from_slice(&32u16.to_le_bytes());
    bss[8] = u8::from(active);
    bss[9] = vif.omac();
    bss[10] = vif.omac(); // hardware BSS (< EXT_BSSID_START)
    bss[12..16].copy_from_slice(&0x10001u32.to_le_bytes()); // station/infra
    bss[16] = 1; // initial connection state
    bss[17] = vif.wmm();
    bss[24..26].copy_from_slice(&u16::from(vif.bmc()).to_le_bytes()); // reserved BMC WCID
    bss[30..32].copy_from_slice(&u16::from(vif.bmc()).to_le_bytes());
    bss
}
/// `mt76_connac_mcu_uni_add_dev` DEV_INFO for the station vif `vif`
/// (`omac_idx`, band 0) with the vif's own address.
pub(super) fn station_device_record_on(
    vif: crate::mt7921::vif_slots::Vif,
    own: [u8; 6],
    active: bool,
) -> Result<[u8; 16], Error> {
    let mut dev = [0u8; 16];
    super::super::cmd::encode_uni_dev_info_update(vif.omac(), 0, active, own, &mut dev)
        .ok_or(Error::Bounds)?;
    Ok(dev)
}

fn scan_event_id(modern: bool) -> u8 {
    if modern {
        connac3::EVENT_ID
    } else {
        0x0d
    }
}

fn scan_done(event: &[u8], modern: bool, sequence: u8) -> Result<bool, Error> {
    let header = event.get(..36).ok_or(Error::MalformedEvent)?;
    let len = usize::from(u16::from_le_bytes([header[24], header[25]])) + 24;
    let body = event.get(36..len).ok_or(Error::MalformedEvent)?;
    if header[28] != scan_event_id(modern) {
        return Ok(false);
    }
    if modern {
        return if header[30] & 4 != 0 {
            connac3::done(body, sequence)
        } else {
            Ok(false)
        };
    }
    Ok(body.get(..8).ok_or(Error::MalformedEvent)?[0] == sequence)
}

impl<B: Backend> Session<B> {
    pub(super) async fn notify(&mut self, command: Command, body: &[u8]) -> Result<(), Error> {
        self.seq = self.seq % 15 + 1;
        self.send(false, &command.encode(self.seq, body)?).await
    }
    pub(super) async fn set_channel_domain(&mut self, domain: &[u8]) -> Result<(), Error> {
        if self.firmware.connac3 {
            self.exchange(Command::Unified { id: 0x15 }, &connac3::domain(domain))
                .await?;
        } else {
            self.notify(
                Command::Ce {
                    id: 0x0f,
                    query: false,
                },
                domain,
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn set_channel_power(
        &mut self,
        permission: super::super::association::TxPermission,
        paths: u8,
        last: bool,
    ) -> Result<(), Error> {
        if self.firmware.connac3 {
            let limit = permission
                .rate_ceiling_for_paths(paths)
                .ok_or(Error::Bounds)?;
            let channels = permission.channels();
            let batches = channels.chunks(3);
            let count = batches.len();
            for (i, batch) in batches.enumerate() {
                let request = connac3::power(permission, batch, limit, last && i + 1 == count);
                self.exchange(Command::Unified { id: 0x2c }, &request)
                    .await?;
            }
        } else {
            let mut limits = permission
                .rate_limits_for_paths(paths)
                .ok_or(Error::Bounds)?;
            limits[6] = u8::from(last);
            self.notify(
                Command::Ce {
                    id: 0x5d,
                    query: false,
                },
                &limits,
            )
            .await?;
            self.confirm_command_progress().await?;
        }
        Ok(())
    }

    pub(super) async fn set_other_beacon_filter(&mut self, enabled: bool) -> Result<(), Error> {
        if self.firmware.connac3 {
            self.exchange(Command::Unified { id: 8 }, &connac3::beacon_filter(enabled))
                .await?;
        } else {
            let mut body = [0; 68];
            body[4] = 2; // bitmap mode, mt7921_mcu_set_rxfilter
            body[12..16].copy_from_slice(&(1u32 << 11).to_le_bytes());
            body[16] = if enabled { 1 } else { 2 };
            self.notify(
                Command::Ce {
                    id: 0x0a,
                    query: false,
                },
                &body,
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn set_station_rx_filter(&mut self) -> Result<(), Error> {
        if self.firmware.connac3 {
            self.exchange(Command::Unified { id: 8 }, &connac3::station_filter())
                .await?;
        } else {
            self.notify(
                Command::Ce {
                    id: 0x0a,
                    query: false,
                },
                &super::monitor::filter(false),
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn scan_setup(&mut self, info: RadioInfo) -> Result<(), Error> {
        // Publish a single unassociated station VIF, not a host netdev: the
        // station owner's own link (the physical interface's HOME vif).
        // Its NO_IR passive domain would revoke the other live station
        // owner's shared channel grant.
        // A live GO beacons on the shared channel; no NO_IR scan domain.
        if self.other_station_permission().is_some() || self.go_plan().is_some() {
            return Err(Error::Busy);
        }
        let vif = self.station.link.vif();
        let mut dev = station_device_record_on(vif, info.capabilities.mac, true)?;
        let mut bss = station_bss_record_on(vif, true);
        if self.firmware.connac3 {
            self.backend.vif_bands()[usize::from(vif.index())] = connac3::BAND_IDX;
            dev[1] = connac3::BAND_IDX;
            bss[11] = connac3::BAND_IDX;
        }
        self.exchange(Command::Unified { id: 1 }, &dev).await?;
        self.exchange(Command::Unified { id: 2 }, &bss).await?;
        // Every exposed band remains NO_IR during passive scan. Association
        // installs a separate authenticated host policy before transmission.
        self.set_channel_domain(&passive_domain(info)).await?;
        if self.firmware.connac3 {
            self.exchange(Command::Unified { id: 8 }, &connac3::beacon_filter(false))
                .await?;
            return Ok(());
        }
        self.exchange(
            Command::Extended {
                id: 0x46,
                query: false,
            },
            &[1, 0, 0, 0],
        )
        .await?;
        let mut rx = [0u8; 76];
        rx[0] = 1;
        rx[1] = 1;
        rx[3] = info.capabilities.phy.spatial_streams;
        rx[4] = (1 << info.capabilities.phy.spatial_streams) - 1;
        self.exchange(
            Command::Extended {
                id: 0x4e,
                query: false,
            },
            &rx,
        )
        .await?;
        Ok(())
    }

    pub(super) async fn scan_passive(&mut self, channels: &[u8]) -> Result<ScanReport, Error> {
        self.scan_with_options_and_policy(channels, &[], ScanOptions::default(), || {
            Err(Error::Authority)
        })
        .await
    }

    pub(super) async fn scan_active_with_policy(
        &mut self,
        channels: &[u8],
        ssids: &[Vec<u8>],
        policy: impl FnMut() -> Result<narf_wireless::reg::RegulatoryDomain, Error>,
    ) -> Result<ScanReport, Error> {
        self.scan_active_with_ies_and_policy(channels, ssids, &[], policy)
            .await
    }
    pub(super) async fn scan_active_with_ies_and_policy(
        &mut self,
        channels: &[u8],
        ssids: &[Vec<u8>],
        extra_ies: &[u8],
        policy: impl FnMut() -> Result<narf_wireless::reg::RegulatoryDomain, Error>,
    ) -> Result<ScanReport, Error> {
        if ssids.is_empty() {
            return Err(Error::Bounds);
        }
        self.scan_with_options_and_policy(
            channels,
            ssids,
            ScanOptions {
                extra_ies,
                random_mac: None,
            },
            policy,
        )
        .await
    }

    pub(super) async fn scan_with_options_and_policy(
        &mut self,
        channels: &[u8],
        ssids: &[Vec<u8>],
        options: ScanOptions<'_>,
        mut policy: impl FnMut() -> Result<narf_wireless::reg::RegulatoryDomain, Error>,
    ) -> Result<ScanReport, Error> {
        validate_scan_options(options)?;
        if self.p2p_rf_busy() || self.sched_scan_running() {
            return Err(Error::Busy);
        }
        let sequence = self.scan_seq % 127 + 1;
        let modern = self.firmware.connac3;
        validate_channels(sequence, channels)?;
        validate_ssids(ssids)?;
        if ssids.is_empty() && !options.extra_ies.is_empty() {
            return Err(Error::Bounds);
        }
        let mut active = if ssids.is_empty() {
            None
        } else {
            Some(ActiveScan::prepare(&policy()?, channels)?)
        };
        let associated = matches!(self.state, State::Associated { .. }).then_some(self.state);
        let (info, setup) = match self.state {
            State::RadioReady(info) => (info, true),
            State::ScanReady(info) | State::Associated { info, .. } => (info, false),
            _ => return Err(Error::Busy),
        };
        let operating = if associated.is_some() {
            if options.random_mac.is_some() || self.data_controls_pending() {
                return Err(Error::Busy);
            }
            self.check_station_tx()?;
            Some(self.station.permission.ok_or(Error::Authority)?)
        } else {
            None
        };
        if let (Some(active), Some(operating)) = (&mut active, operating) {
            let occupied = operating.channels();
            for (channel, permission) in &mut active.permissions {
                if permission.country != operating.country {
                    return Err(Error::Authority);
                }
                if permission.band() == operating.band() && occupied.contains(channel) {
                    // A scan's per-channel 20MHz row cannot raise the live
                    // operating width's ceiling while firmware remains linked.
                    permission.power_dbm = permission.power_dbm.min(operating.power_dbm);
                }
            }
        }
        if channels.iter().any(|channel| {
            match super::super::channel::from_rx_channel(*channel) {
                // MT_NIC_CAP_6G gates the 6 GHz band.
                Some((super::super::channel::Band::Ghz6, _)) => {
                    !super::super::six_ghz::qualified(info)
                }
                Some((band, _)) => info.capabilities.phy.bands & band.capability() == 0,
                None => true,
            }
        }) {
            return Err(Error::InvalidIdentity);
        }
        // 6 GHz channels are only ever scanned passively (ActiveScan has no
        // 6 GHz grant and refuses them above), under a NO_IR 6 GHz domain.
        let six = channels.iter().any(|&channel| {
            super::super::channel::from_rx_channel(channel)
                .is_some_and(|(band, _)| band == super::super::channel::Band::Ghz6)
        });
        if let Some(active) = &active {
            for (_, permission) in &active.permissions {
                permission
                    .rate_ceiling_for_paths(info.capabilities.phy.spatial_streams)
                    .ok_or(Error::Bounds)?;
            }
        }
        let random_address = if let Some(random) = options.random_mac {
            self.backend.check()?;
            let mut address = [0; 6];
            self.backend.random_bytes(&mut address)?;
            for ((byte, supplied), mask) in address.iter_mut().zip(random.addr).zip(random.mask) {
                *byte = (*byte & !mask) | (supplied & mask);
            }
            // Source get_random_mask_addr is host-side; firmware receives
            // one resolved address, not addr/mask or a fabricated RNG seed.
            Some(address)
        } else {
            None
        };
        let vif = self.station.link.vif().index();
        let request = if modern {
            connac3::request(
                sequence,
                vif,
                channels,
                ssids,
                options.extra_ies,
                random_address,
                connac3::ProbeCaps::of(info),
            )?
        } else {
            let mut body = if ssids.is_empty() {
                scan_request(sequence, channels)?
            } else {
                active_scan_request_with_ies(sequence, channels, ssids, options.extra_ies)?
            };
            if let Some(address) = random_address {
                body[6] |= 1;
                body[1116..1122].copy_from_slice(&address);
            }
            body
        };
        self.scan_seq = sequence;
        self.boot_started = Some(self.backend.now_ns());
        self.scanning = associated.is_some();
        self.scan_packets.clear();
        let result = async {
            if setup {
                self.stage(Stage::ScanSetup);
                self.scan_setup(info).await?;
            }
            if let Some(active) = &active {
                // A repeat scan already has a VIF. It must still reserve the
                // retained owner before power/PSE/domain DMA can suspend;
                // cancellation at these earlier awaits cannot leave ScanReady.
                if !setup {
                    self.stage(Stage::ScanSetup);
                }
                // Include the live occupied channel in the same SKU batch.
                // Stable band ordering keeps operating rows before overlapping
                // (clipped) scan rows, while preserving Linux's 2G/5G order.
                let mut rows: Vec<_> = operating
                    .into_iter()
                    .chain(active.permissions.iter().map(|(_, permission)| *permission))
                    .collect();
                rows.sort_by_key(|p| p.band().map(|b| b.scan_tag()));
                for (i, &permission) in rows.iter().enumerate() {
                    if operating.is_some() {
                        self.check_station_tx()?;
                    }
                    active.current(&policy()?, channels)?;
                    let last = rows
                        .get(i + 1)
                        .is_none_or(|next| modern && permission.band() != next.band());
                    self.set_channel_power(permission, info.capabilities.phy.spatial_streams, last)
                        .await?;
                }
                active.current(&policy()?, channels)?;
                self.set_channel_domain(&match operating {
                    Some(permission) => associated::associated_domain(
                        info,
                        permission,
                        Some(active),
                        channels,
                        six,
                    )?,
                    None => active.domain(channels),
                })
                .await?;
                // Scan is the first autonomous probe-producing command.
                active.current(&policy()?, channels)?;
            }
            if six {
                self.set_channel_domain(&match operating {
                    Some(permission) => {
                        associated::associated_domain(info, permission, None, channels, true)?
                    }
                    None => passive_domain_6ghz(info),
                })
                .await?;
            }
            // Discard bounded stale completions before this scan's command.
            self.events
                .retain(|event| event.get(28) != Some(&scan_event_id(modern)));
            self.stage(Stage::ScanWait);
            if operating.is_some() {
                self.check_station_tx()?;
            }
            if modern {
                self.exchange(connac3::SCAN, &request).await?;
            } else {
                self.notify(
                    Command::Ce {
                        id: 3,
                        query: false,
                    },
                    &request,
                )
                .await?;
            }
            rx_diag::reset();
            let mut report = ScanReport {
                bss: Vec::new(),
                beaconed: Vec::new(),
                timings: Default::default(),
                received: 0,
                ignored: 0,
                truncated: false,
            };
            if let Some(associated) = associated {
                self.wait_associated_scan(
                    associated,
                    sequence,
                    channels,
                    active.as_ref(),
                    &mut policy,
                    &mut report,
                )
                .await?;
            } else {
                // The unsolicited completion can beat the command ACK on the MCU ring.
                let mut done = false;
                while let Some(i) = self
                    .events
                    .iter()
                    .position(|e| e.get(28) == Some(&scan_event_id(modern)))
                {
                    done |= scan_done(&self.events.remove(i).unwrap(), modern, sequence)?;
                }
                self.wait(15_000, |backend| {
                    if let Some(active) = &active {
                        active.current(&policy()?, channels)?;
                    }
                    let drain =
                        |backend: &mut B, report: &mut ScanReport, budget| -> Result<(), Error> {
                            for _ in 0..budget {
                                let Some(packet) = backend.receive_data()? else {
                                    break;
                                };
                                report.observe(
                                    &packet,
                                    info.capabilities.phy.spatial_streams,
                                    channels,
                                    modern,
                                );
                            }
                            Ok(())
                        };
                    if !done {
                        // receive_data can move an MCU event into the reply queue.
                        drain(backend, &mut report, 16)?;
                        if let Some(event) = backend.receive()? {
                            done = scan_done(&event, modern, sequence)?;
                            if !done {
                                report.ignored = report.ignored.saturating_add(1);
                            }
                        }
                    }
                    if done {
                        // The completion may be the last IRQ. Drain the data ring
                        // on this wake, with a bound for a continuously busy radio.
                        drain(backend, &mut report, 64)?;
                    }
                    Ok(done.then_some(()))
                })
                .await?;
            }
            if let Some(permission) = operating {
                self.restore_associated_scan_power(info, permission).await?;
            } else if active.is_some() || six {
                // Probe permission belongs to this scan, not the idle VIF.
                // Passive follow-up scans inherit a NO_IR-only domain.
                self.set_channel_domain(&passive_domain(info)).await?;
            }
            Ok(report)
        }
        .await;
        match result {
            Ok(report) => {
                self.station.beacon_timings.merge(&report.timings);
                self.state = associated.unwrap_or(State::ScanReady(info));
                self.scanning = false;
                self.boot_started = None;
                Ok(report)
            }
            Err(error) => {
                let stage = match self.state {
                    State::Running(stage) => stage,
                    _ => Stage::ScanWait,
                };
                if associated.is_some() {
                    // Close carrier/key/epoch authority before the first
                    // best-effort cancellation wait can yield to another task.
                    self.fail_data(error);
                }
                if active.is_some() {
                    // Best effort only: neither DMA receipt proves firmware
                    // scan-idle. Keep this attempt terminal and require reset
                    // even when cancellation/domain closure can be submitted.
                    if modern {
                        let _ = self
                            .exchange(connac3::SCAN, &connac3::cancel(sequence, vif))
                            .await;
                    } else {
                        let _ = self
                            .notify(
                                Command::Ce {
                                    id: 0x1b,
                                    query: false,
                                },
                                &[sequence, 0, 0, 0],
                            )
                            .await;
                    }
                    let _ = self.set_channel_domain(&passive_domain(info)).await;
                }
                self.scan_packets.clear();
                self.scanning = false;
                self.boot_started = None;
                self.state = State::Failed { stage, error };
                Err(error)
            }
        }
    }
}
