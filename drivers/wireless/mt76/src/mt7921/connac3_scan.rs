//! MT7925 foreground scan wire formats (Linux mt7925/{mcu.c,mcu.h,mac.c}).
use super::*;
use crate::mt7921::{association::TxPermission, channel, txrx};

/// mt7925_mac_link_bss_add lets firmware select the radio for the station.
pub(super) const BAND_IDX: u8 = 0xff;
pub(super) const EVENT_ID: u8 = 0x0e;
pub(super) const SCAN: Command = Command::Unified { id: 0x16 };

fn tlv(bytes: &mut Vec<u8>, tag: u16, length: usize) -> &mut [u8] {
    let start = bytes.len();
    bytes.resize(start + length, 0);
    bytes[start..start + 2].copy_from_slice(&tag.to_le_bytes());
    bytes[start + 2..start + 4].copy_from_slice(&(length as u16).to_le_bytes());
    &mut bytes[start + 4..]
}

pub(super) fn request(
    sequence: u8,
    vif: u8,
    channels: &[u8],
    ssids: &[Vec<u8>],
    ies: &[u8],
    random: Option<[u8; 6]>,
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
    if !ies.is_empty() {
        // Linux reserves one shared scan IE budget for all band TLVs.
        let ie_size = 8 + ies.len();
        if bands.iter().filter(|&&present| present).count() * ie_size
            > 8 + usize::from(MAX_SCAN_IE_LEN)
        {
            return Err(Error::Bounds);
        }
        for (i, present) in bands.iter().enumerate() {
            if *present {
                let ie = tlv(&mut body, 13, ie_size);
                ie[..2].copy_from_slice(&(ies.len() as u16).to_le_bytes());
                ie[2] = i as u8 + 1;
                ie[4..].copy_from_slice(ies);
            }
        }
    }
    Ok(body)
}

pub(super) fn cancel(sequence: u8, vif: u8) -> [u8; 12] {
    [sequence, vif, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0]
}

/// mt7925_mcu_set_rxfilter, bitmap mode on the primary PHY. While the VIF
/// is unassociated its RX filter must pass beacons from other BSSs.
pub(super) fn receive_beacons() -> [u8; 72] {
    let mut request = [0; 72];
    request[4..6].copy_from_slice(&12u16.to_le_bytes());
    request[6..8].copy_from_slice(&68u16.to_le_bytes());
    request[8] = 1;
    request[16..20].copy_from_slice(&(1u32 << 11).to_le_bytes()); // DROP_OTHER_BEACON
    request[20] = 2; // MT7925_FIF_BIT_CLR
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
    let r0 = word(packet, 0)?;
    if txrx::connac3_rx_packet(r0) != txrx::RxPacket::Normal {
        return None;
    }
    let packet = packet.get(..(r0 & 0xffff) as usize)?;
    let r1 = word(packet, 4)?;
    let r2 = word(packet, 8)?;
    let r3 = word(packet, 12)?;
    let r4 = word(packet, 16)?;
    // CM and CLM describe a missing cipher/key match. Linux accepts native
    // plaintext management frames with these bits set for an unassociated AP.
    // ICV and MIC failures still invalidate the frame.
    if r1 & (3 << 25) != 0
        || r2 & ((1 << 7) | (31 << 16) | (7 << 23) | (1 << 27)) != 0
        || r3 & (1 << 24) != 0
        || r4 & 3 != 0
    {
        return None;
    }
    let mut offset = 32;
    for flag in [19, 16, 17] {
        // RXD groups 4, 1, 2
        if r1 & (1 << flag) != 0 {
            offset += 16;
        }
    }
    let rcpi = if r1 & (1 << 18) != 0 {
        let rcpi = word(packet, offset + 12)?; // P-RXV DW3
        offset += 16;
        Some(rcpi)
    } else {
        None
    };
    if r1 & (1 << 20) != 0 {
        rcpi?; // C-RXV follows P-RXV
        offset += 96;
    }
    offset += 2 * ((r2 >> 13) & 7) as usize;
    Some((packet.get(offset..)?, (r3 >> 8) as u8, rcpi))
}

#[cfg(feature = "builtin")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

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
