// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Ethernet/802.11 conversion and receive admission for one BSS.

use super::scan_api::Mpdu;
use alloc::{boxed::Box, vec, vec::Vec};

/// TKIP and WEP frames of an external-supplicant association.
#[path = "frame_api_legacy.rs"]
pub mod legacy;

pub fn management(subtype: u8, local: [u8; 6], ap: [u8; 6], sequence: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 24];
    bytes[0] = subtype;
    bytes[4..10].copy_from_slice(&ap);
    bytes[10..16].copy_from_slice(&local);
    bytes[16..22].copy_from_slice(&ap);
    bytes[22..24].copy_from_slice(&((sequence & 0xfff) << 4).to_le_bytes());
    bytes.extend_from_slice(body);
    bytes
}

pub fn transmit(
    local: [u8; 6],
    ap: [u8; 6],
    sequence: u16,
    ethernet: &[u8],
    protected: bool,
) -> Option<Vec<u8>> {
    if !(14..=1514).contains(&ethernet.len())
        || ethernet[6..12] != local
        || u16::from_be_bytes([ethernet[12], ethernet[13]]) < 0x600
    {
        return None;
    }
    let mut bytes = management(8, local, ap, sequence, &[]);
    bytes[1] = 1 | if protected { 0x40 } else { 0 };
    bytes[16..22].copy_from_slice(&ethernet[..6]);
    bytes.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0]);
    bytes.extend_from_slice(&ethernet[12..]);
    Some(bytes)
}

/// Add QoS control after WMM negotiation. Firmware selects the TX BA policy.
pub fn transmit_qos(
    local: [u8; 6],
    ap: [u8; 6],
    sequence: u16,
    ethernet: &[u8],
    protected: bool,
    tid: u8,
) -> Option<Vec<u8>> {
    if tid > 7 {
        return None;
    }
    let mut frame = transmit(local, ap, sequence, ethernet, protected)?;
    frame[0] |= 0x80;
    frame.splice(24..24, [tid, 0]);
    Some(frame)
}

#[derive(Debug, Default, Clone)]
pub struct Replay {
    pub pairwise: [u64; 17],
    pub group: [[u64; 17]; 4],
    pub group_valid: [bool; 4],
    sequences: [Option<u16>; 17],
    subframes: [u8; 17],
    amsdu_open: [bool; 17],
    // 0 = plaintext, 1 = pairwise, 2..5 = GTK index. A continuation may
    // reuse a PN only within the same key's authenticated aggregate.
    amsdu_key: [u8; 17],
    /// TKIP Michael RX keys, software WEP keys and the pending Michael MIC
    /// failure, once a TKIP/WEP key is installed.
    pub legacy: Option<Box<legacy::LegacyRx>>,
}

/// One further MLD link's group-key receive floors, per key index and TID.
/// mac80211 keeps a GTK per link (`rx->link->gtk[idx]`, rx.c) with its own
/// `rx_pn[queue]` (wpa.c `ieee80211_crypto_ccmp_decrypt`); pairwise PN and
/// duplicate/A-MSDU tracking stay MLD-wide.
#[derive(Debug, Default, Clone)]
pub struct GroupReplay {
    pub group: [[u64; 17]; 4],
    pub valid: [bool; 4],
}

impl GroupReplay {
    /// Adopt a newly installed GTK's authenticated receive floor.
    pub fn install(&mut self, key_id: u8, rx_pn: u64) {
        let id = usize::from(key_id & 3);
        self.group[id].fill(rx_pn);
        self.valid[id] = true;
    }
}

impl Replay {
    /// Exchange the group floors with one further link's table, so a group
    /// frame received on that link is checked (and advances) only that
    /// link's GTK replay state. Call again to restore.
    pub fn swap_group(&mut self, link: &mut GroupReplay) {
        core::mem::swap(&mut self.group, &mut link.group);
        core::mem::swap(&mut self.group_valid, &mut link.valid);
    }

    /// The TKIP/WEP receive state, created on first use.
    pub fn legacy_mut(&mut self) -> &mut legacy::LegacyRx {
        self.legacy.get_or_insert_with(Default::default)
    }

    /// A pending Michael MIC failure (`cfg80211_michael_mic_failure`).
    pub fn take_michael_failure(&mut self) -> Option<legacy::MichaelFailure> {
        self.legacy.as_mut()?.take_failure()
    }

    pub fn reset_pairwise(&mut self) {
        self.pairwise.fill(0);
        self.reset_subframes();
    }

    pub fn reset_subframes(&mut self) {
        self.sequences.fill(None);
        self.subframes.fill(0);
        self.amsdu_open.fill(false);
        self.amsdu_key.fill(0);
    }
}

pub fn receive(
    mpdu: &Mpdu<'_>,
    local: [u8; 6],
    ap: [u8; 6],
    secure: bool,
    replay: &mut Replay,
) -> Option<Vec<u8>> {
    let frame = mpdu.frame;
    if frame.len() < 24
        || frame[0] & 0x0f != 8
        || frame[0] & 0x40 != 0
        || frame[1] & 7 != 2
        || frame[10..16] != ap
        || (frame[4..10] != local && frame[4] & 1 == 0)
        || frame[22] & 0xf != 0
    {
        return None;
    }
    let qos = frame[0] & 0x80 != 0;
    let tid = if qos {
        (*frame.get(24)? & 0xf) as usize
    } else {
        16
    };
    if qos && *frame.get(24)? & 0x80 != 0 && !mpdu.amsdu {
        return None;
    } // Raw aggregates are never mistaken for firmware-deaggregated MPDUs.
    let sequence = u16::from_le_bytes(frame[22..24].try_into().ok()?);
    let continuation = mpdu.amsdu
        && replay.amsdu_open[tid]
        && replay.sequences[tid] == Some(sequence)
        && mpdu.amsdu_index == replay.subframes[tid].saturating_add(1);
    // Firmware may number the initial subframe zero (also used by ordinary
    // MPDUs) or one. A missing initial prefix still needs a fresh PN; only
    // a consecutive member of an open aggregate may reuse that PN.
    if (mpdu.amsdu && (!qos || (mpdu.amsdu_index > 1 && !continuation)))
        || (!mpdu.amsdu && mpdu.amsdu_index != 0)
    {
        return None;
    }
    let header_len = 24
        + if qos {
            2 + if frame[1] & 0x80 != 0 { 4 } else { 0 }
        } else {
            0
        };
    let encrypted = frame[1] & 0x40 != 0;
    let mut update = None;
    let mut key_context = 0;
    let owned_body;
    let body = if encrypted {
        if !secure {
            return None;
        }
        // TKIP/WEP (firmware or host WEP) first; otherwise hardware
        // authenticates CCM/GCM. The host maintains replay state per key and
        // TID and never advances a PN/TSC before MIC validation.
        let opened = match legacy::open_for(mpdu, header_len, replay.legacy.as_deref()) {
            legacy::Open::Drop => return None,
            legacy::Open::Legacy(opened) => Some(opened),
            legacy::Open::NotLegacy => None,
        };
        let (pn, key_id) = match &opened {
            Some(opened) => (opened.pn, opened.key_id),
            None => {
                if !super::sc_security::rx_decrypted(mpdu.status & 0x740) {
                    return None;
                }
                let iv: &[u8; 8] = frame.get(header_len..header_len + 8)?.try_into().ok()?;
                let (pn, key_id) = narf_wireless::ccmp::decode_ccmp_header(iv).ok()?;
                (Some(pn), key_id)
            }
        };
        let multicast = frame[4] & 1 != 0;
        key_context = if multicast { 2 + key_id } else { 1 };
        // WEP has no sequence counter (and a unicast frame may use any
        // default key index); TKIP and CCMP/GCMP have one per key and TID.
        if let Some(pn) = pn {
            let previous = if multicast {
                if !replay.group_valid[key_id as usize] {
                    return None;
                }
                replay.group[key_id as usize][tid]
            } else {
                if key_id != 0 {
                    return None;
                }
                replay.pairwise[tid]
            };
            if pn < previous
                || (pn == previous && !continuation)
                || (continuation && (pn != previous || replay.amsdu_key[tid] != key_context))
            {
                return None;
            }
            update = Some((pn, key_id as usize, multicast));
        }
        match opened {
            Some(opened) => {
                let keys = replay.legacy_mut();
                owned_body = opened.finish(frame, if qos { tid as u8 } else { 0 }, keys)?;
                &owned_body[..]
            }
            None => mpdu.body(header_len, 8)?,
        }
    } else {
        if continuation && replay.amsdu_key[tid] != key_context {
            return None;
        }
        mpdu.body(header_len, 0)?
    };
    if body.len() < 8 || body[..6] != [0xaa, 0xaa, 3, 0, 0, 0] {
        return None;
    }
    // The controlled port never forwards plaintext data on a secured
    // BSS. EAPOL is consumed by the station controller, not by IP.
    if secure && !encrypted && body[6..8] != [0x88, 0x8e] {
        return None;
    }
    if !continuation && (frame[1] & 8 != 0 || mpdu.amsdu) && replay.sequences[tid] == Some(sequence)
    {
        return None;
    }
    if let Some((pn, key, multicast)) = update {
        if multicast {
            replay.group[key][tid] = pn;
        } else {
            replay.pairwise[tid] = pn;
        }
    }
    replay.sequences[tid] = Some(sequence);
    replay.subframes[tid] = mpdu.amsdu_index;
    replay.amsdu_open[tid] = mpdu.amsdu && !mpdu.amsdu_last;
    replay.amsdu_key[tid] = key_context;
    let mut ethernet = Vec::with_capacity(body.len() + 6);
    ethernet.extend_from_slice(&frame[4..10]);
    ethernet.extend_from_slice(&frame[16..22]);
    ethernet.extend_from_slice(&body[6..]);
    Some(ethernet)
}
