// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! TKIP and WEP data frames of an external-supplicant association.
//!
//! The firmware decrypts TKIP (and WEP on the mvm families) with the
//! installed station key and reports it in the MPDU status
//! (`mvm/rxmq.c::iwl_mvm_rx_crypto`, `mld/rx.c::iwl_mld_rx_crypto`):
//! ICV_OK is required, `!MIC_OK` is a Michael MIC failure
//! (`RX_FLAG_MMIC_ERROR`), and the ICV and Michael MIC are stripped only when
//! the RX packet has `FH_RSCSR_RADA_EN` (else the host strips the ICV and
//! verifies Michael itself, mac80211 `wpa.c::ieee80211_rx_h_michael_mic_verify`).
//! The IV stays in the frame: the host checks the TKIP TSC per key and TID
//! (`tkip.c::ieee80211_tkip_decrypt_data`) and updates it only after the
//! Michael check. Bz/Sc (mld) run WEP in software (`iwl_mld_set_key_add`
//! returns -EOPNOTSUPP): the frame arrives undecrypted and the host runs
//! `wep.c::ieee80211_wep_decrypt` (RC4 over IV || key, CRC-32 ICV).
use super::super::scan_api::Mpdu;
use alloc::vec::Vec;
use zeroize::Zeroize;

/// `MICHAEL_MIC_LEN`.
pub const MIC_LEN: usize = 8;
/// `IEEE80211_TKIP_IV_LEN`.
pub const TKIP_IV_LEN: usize = 8;
/// `IEEE80211_WEP_IV_LEN`.
pub const WEP_IV_LEN: usize = 4;
/// `IEEE80211_WEP_ICV_LEN` = `IEEE80211_TKIP_ICV_LEN`.
pub const ICV_LEN: usize = 4;

/// `IWL_RX_MPDU_STATUS_SEC_*` (`fw/api/rx.h`).
const SEC_MASK: u32 = 0x7 << 8;
const SEC_WEP: u32 = 0x1 << 8;
const SEC_CCM: u32 = 0x2 << 8;
const SEC_TKIP: u32 = 0x3 << 8;
const SEC_GCM: u32 = 0x5 << 8;
const ICV_OK: u32 = 1 << 5;
const MIC_OK: u32 = 1 << 6;
/// `IWL_RX_MPDU_RES_STATUS_TTAK_OK`, before `IWL_UCODE_TLV_API_DEPRECATE_TTAK`.
const TTAK_OK: u32 = 1 << 7;

/// One pending `cfg80211_michael_mic_failure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MichaelFailure {
    /// `NL80211_KEYTYPE_GROUP` (A1 group addressed), else PAIRWISE.
    pub group: bool,
    pub key_idx: u8,
}

/// A host WEP key (5 or 13 octets).
#[derive(Clone)]
pub struct WepKey {
    bytes: [u8; 13],
    len: u8,
}

impl WepKey {
    pub fn new(material: &[u8]) -> Option<Self> {
        if !matches!(material.len(), 5 | 13) {
            return None;
        }
        let mut bytes = [0; 13];
        bytes[..material.len()].copy_from_slice(material);
        Some(Self {
            bytes,
            len: material.len() as u8,
        })
    }
    pub fn material(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl core::fmt::Debug for WepKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WepKey")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Drop for WepKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// The TKIP/WEP receive keys of one association (mac80211 keeps them in each
/// `ieee80211_key`), and the Michael MIC failure waiting for its report.
#[derive(Clone, Default)]
pub struct LegacyRx {
    /// Michael RX key (`key[NL80211_TKIP_DATA_OFFSET_RX_MIC_KEY..]`) of the
    /// pairwise TKIP key.
    pairwise_mic: Option<[u8; MIC_LEN]>,
    /// The same for each TKIP GTK index.
    group_mic: [Option<[u8; MIC_LEN]>; 4],
    /// Software WEP keys by index (mld).
    wep: [Option<WepKey>; 4],
    /// Status bit 7 is TTAK_OK (the firmware lacks DEPRECATE_TTAK).
    pub ttak_status: bool,
    /// A firmware WEP key was installed (mvm), so SEC_WEP frames are ours.
    pub firmware_wep: bool,
    pub failure: Option<MichaelFailure>,
}

impl core::fmt::Debug for LegacyRx {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LegacyRx")
            .field("pairwise_tkip", &self.pairwise_mic.is_some())
            .field("ttak_status", &self.ttak_status)
            .field("failure", &self.failure)
            .finish_non_exhaustive()
    }
}

impl Drop for LegacyRx {
    fn drop(&mut self) {
        if let Some(key) = &mut self.pairwise_mic {
            key.zeroize();
        }
        for key in self.group_mic.iter_mut().flatten() {
            key.zeroize();
        }
    }
}

impl LegacyRx {
    /// A TKIP key was installed: keep its Michael RX key. `key` is the
    /// 32-octet nl80211 TKIP key (TK, TX MIC key, RX MIC key).
    pub fn install_tkip(&mut self, pairwise: bool, idx: u8, key: &[u8]) {
        let Some(mic) = key
            .get(24..32)
            .and_then(|mic| <[u8; MIC_LEN]>::try_from(mic).ok())
        else {
            return;
        };
        if pairwise {
            self.pairwise_mic = Some(mic);
        } else if let Some(slot) = self.group_mic.get_mut(usize::from(idx)) {
            *slot = Some(mic);
        }
    }
    /// A software WEP key (mld) at `idx`.
    pub fn install_wep(&mut self, idx: u8, material: &[u8]) -> bool {
        match (self.wep.get_mut(usize::from(idx)), WepKey::new(material)) {
            (Some(slot), Some(key)) => {
                *slot = Some(key);
                true
            }
            _ => false,
        }
    }
    /// The key at this identity was removed or replaced by another cipher.
    pub fn remove(&mut self, pairwise: bool, idx: u8) {
        if pairwise {
            if let Some(key) = &mut self.pairwise_mic {
                key.zeroize();
            }
            self.pairwise_mic = None;
        } else if let Some(slot) = self.group_mic.get_mut(usize::from(idx)) {
            if let Some(key) = slot {
                key.zeroize();
            }
            *slot = None;
        }
        if !pairwise {
            if let Some(slot) = self.wep.get_mut(usize::from(idx)) {
                *slot = None;
            }
        }
    }
    pub fn software_wep(&self, idx: u8) -> Option<&WepKey> {
        self.wep.get(usize::from(idx))?.as_ref()
    }
    /// The pending Michael MIC failure, once.
    pub fn take_failure(&mut self) -> Option<MichaelFailure> {
        self.failure.take()
    }
}

/// How the MIC of an opened TKIP frame is still to be checked.
enum Mic {
    /// WEP: there is no MIC.
    None,
    /// Firmware stripped and verified it (RADA).
    Verified,
    /// Firmware reported `!MIC_OK`.
    Failed,
    /// The MIC is in the body; verify it with this RX key.
    Host([u8; MIC_LEN]),
}

/// A protected MPDU under a TKIP or WEP key, opened but not yet admitted.
pub(super) struct Opened {
    /// The TKIP TSC (48 bits); WEP has none.
    pub pn: Option<u64>,
    pub key_id: u8,
    body: Vec<u8>,
    mic: Mic,
}

impl Drop for Opened {
    fn drop(&mut self) {
        if let Mic::Host(key) = &mut self.mic {
            key.zeroize();
        }
    }
}

pub(super) enum Open {
    /// Not a TKIP/WEP frame: CCMP/GCMP or nothing.
    NotLegacy,
    Drop,
    Legacy(Opened),
}

/// `ieee80211_get_tkip_iv`/the TKIP IV: TSC1, WEPSeed, TSC0, KeyID|ExtIV,
/// TSC2..TSC5.
fn tkip_iv(iv: &[u8]) -> Option<(u64, u8)> {
    let iv: &[u8; TKIP_IV_LEN] = iv.get(..TKIP_IV_LEN)?.try_into().ok()?;
    if iv[3] & 0x20 == 0 {
        return None;
    }
    let tsc = u64::from(iv[2])
        | u64::from(iv[0]) << 8
        | u64::from(u32::from_le_bytes([iv[4], iv[5], iv[6], iv[7]])) << 16;
    Some((tsc, iv[3] >> 6))
}

/// The IEEE CRC-32 (`crc32_le(~0, ..) ^ ~0`), the WEP ICV.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// [`open`] with the association's keys, if any (without them TKIP and WEP
/// frames drop). Kept out of line: the receive paths' frames stay as they
/// were.
#[inline(never)]
pub(super) fn open_for(mpdu: &Mpdu<'_>, header_len: usize, keys: Option<&LegacyRx>) -> Open {
    match keys {
        Some(keys) => open(mpdu, header_len, keys),
        None => open(mpdu, header_len, &LegacyRx::default()),
    }
}

/// Open one protected data MPDU (`header_len` covers the QoS header). The
/// frame's own IV and trailer are taken as the firmware left them.
#[inline(never)]
pub(super) fn open(mpdu: &Mpdu<'_>, header_len: usize, keys: &LegacyRx) -> Open {
    let frame = mpdu.frame;
    let multicast = frame.get(4).is_some_and(|a1| a1 & 1 != 0);
    let status = mpdu.status;
    match status & SEC_MASK {
        SEC_TKIP => {
            // No A-MSDU under TKIP (mac80211 legacy association); ICV_OK
            // is required, and before DEPRECATE_TTAK so is TTAK_OK (Linux
            // falls back to software TKIP, which this owner has not).
            if mpdu.amsdu || status & ICV_OK == 0 || keys.ttak_status && status & TTAK_OK == 0 {
                return Open::Drop;
            }
            let Some((tsc, key_id)) = frame.get(header_len..).and_then(tkip_iv) else {
                return Open::Drop;
            };
            let rx_key = if multicast {
                keys.group_mic[usize::from(key_id)]
            } else if key_id == 0 {
                keys.pairwise_mic
            } else {
                None
            };
            let Some(rx_key) = rx_key else {
                return Open::Drop;
            };
            let Some(body) = mpdu.body(header_len, TKIP_IV_LEN) else {
                return Open::Drop;
            };
            let (body, mic) = if status & MIC_OK == 0 {
                (body.to_vec(), Mic::Failed)
            } else if mpdu.rada {
                (body.to_vec(), Mic::Verified)
            } else {
                // The host strips the ICV; the Michael MIC precedes it.
                let Some(len) = body.len().checked_sub(ICV_LEN + MIC_LEN) else {
                    return Open::Drop;
                };
                (body[..len + MIC_LEN].to_vec(), Mic::Host(rx_key))
            };
            Open::Legacy(Opened {
                pn: Some(tsc),
                key_id,
                body,
                mic,
            })
        }
        SEC_WEP => {
            if mpdu.amsdu || status & ICV_OK == 0 || !keys.firmware_wep {
                return Open::Drop;
            }
            let Some(key_id) = frame.get(header_len + 3).map(|id| id >> 6) else {
                return Open::Drop;
            };
            let Some(body) = mpdu.body(header_len, WEP_IV_LEN) else {
                return Open::Drop;
            };
            let end = if mpdu.rada {
                body.len()
            } else {
                match body.len().checked_sub(ICV_LEN) {
                    Some(end) => end,
                    None => return Open::Drop,
                }
            };
            Open::Legacy(Opened {
                pn: None,
                key_id,
                body: body[..end].to_vec(),
                mic: Mic::None,
            })
        }
        SEC_CCM | SEC_GCM => Open::NotLegacy,
        _ => {
            // Not decrypted by firmware: software WEP when this index has a
            // host key (`ieee80211_crypto_wep_decrypt`), else not ours.
            let Some(iv) = frame.get(header_len..header_len + WEP_IV_LEN) else {
                return Open::NotLegacy;
            };
            // A TKIP/CCMP/GCMP IV has ExtIV; WEP never does.
            if iv[3] & 0x20 != 0 || mpdu.amsdu {
                return Open::NotLegacy;
            }
            let key_id = iv[3] >> 6;
            let Some(key) = keys.software_wep(key_id) else {
                return Open::NotLegacy;
            };
            let Some(data) = mpdu.body(header_len, WEP_IV_LEN) else {
                return Open::Drop;
            };
            match wep_decrypt(iv, key.material(), data) {
                Some(body) => Open::Legacy(Opened {
                    pn: None,
                    key_id,
                    body,
                    mic: Mic::None,
                }),
                None => Open::Drop,
            }
        }
    }
}

/// `ieee80211_wep_decrypt_data`: RC4 with IV || key over data || ICV, and
/// the CRC-32 check. Returns the plaintext without its ICV.
pub fn wep_decrypt(iv: &[u8], key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let len = data.len().checked_sub(ICV_LEN)?;
    let mut seed = [0u8; 16];
    seed[..3].copy_from_slice(iv.get(..3)?);
    seed[3..3 + key.len()].copy_from_slice(key);
    let mut rc4 = narf_crypto::rc4::Rc4::new(&seed[..3 + key.len()])?;
    seed.zeroize();
    let mut plain = data.to_vec();
    rc4.apply(&mut plain);
    let icv = u32::from_le_bytes(plain[len..].try_into().ok()?);
    if crc32(&plain[..len]) != icv {
        plain.zeroize();
        return None;
    }
    plain.truncate(len);
    Some(plain)
}

/// `ieee80211_wep_encrypt_data` after `ieee80211_wep_add_iv`: insert the IV
/// (with the key index) after the `header_len`-octet MAC header and encrypt
/// the body and its ICV in place.
pub fn wep_encrypt(frame: &mut Vec<u8>, header_len: usize, iv: [u8; 3], key_id: u8, key: &[u8]) {
    let mut tail = frame.split_off(header_len.min(frame.len()));
    let icv = crc32(&tail).to_le_bytes();
    tail.extend_from_slice(&icv);
    let mut seed = [0u8; 16];
    seed[..3].copy_from_slice(&iv);
    seed[3..3 + key.len()].copy_from_slice(key);
    if let Some(mut rc4) = narf_crypto::rc4::Rc4::new(&seed[..3 + key.len()]) {
        rc4.apply(&mut tail);
    }
    seed.zeroize();
    frame.extend_from_slice(&iv);
    frame.push(key_id << 6);
    frame.append(&mut tail);
}

/// `ieee80211_wep_get_iv`: the next IV of a host WEP transmitter, skipping
/// the weak (FMS) class `xx ff B` with `3 <= B < 3 + keylen`.
pub fn next_wep_iv(state: &mut u32, key_len: usize) -> [u8; 3] {
    *state = state.wrapping_add(1);
    if *state & 0xff00 == 0xff00 {
        let b = (*state >> 16) & 0xff;
        if b >= 3 && (b as usize) < 3 + key_len {
            *state = state.wrapping_add(0x0100);
        }
    }
    [(*state >> 16) as u8, (*state >> 8) as u8, *state as u8]
}

/// Append the Michael MIC space mac80211 reserves for a hardware TKIP key
/// (`IEEE80211_KEY_FLAG_PUT_MIC_SPACE`, `ieee80211_tx_h_michael_mic_add`):
/// zeroes the firmware overwrites.
pub fn put_mic_space(frame: &mut Vec<u8>) {
    frame.extend_from_slice(&[0; MIC_LEN]);
}

impl Opened {
    /// The frame passed the replay check: the Michael MIC verdict
    /// (`ieee80211_rx_h_michael_mic_verify`). `None` drops the frame; a
    /// failure is kept for `cfg80211_michael_mic_failure`. `tid` is the QoS
    /// TID, 0 for non-QoS data.
    #[inline(never)]
    pub(super) fn finish(mut self, frame: &[u8], tid: u8, keys: &mut LegacyRx) -> Option<Vec<u8>> {
        let group = frame.get(4).is_some_and(|a1| a1 & 1 != 0);
        let failure = MichaelFailure {
            group,
            key_idx: self.key_id,
        };
        match core::mem::replace(&mut self.mic, Mic::None) {
            Mic::None | Mic::Verified => Some(core::mem::take(&mut self.body)),
            Mic::Failed => {
                keys.failure = Some(failure);
                None
            }
            Mic::Host(mut key) => {
                let len = self.body.len().checked_sub(MIC_LEN)?;
                let da: [u8; 6] = frame.get(4..10)?.try_into().ok()?;
                let sa: [u8; 6] = frame.get(16..22)?.try_into().ok()?;
                let mic =
                    narf_crypto::michael_mic::michael_mic(&key, &da, &sa, tid, &self.body[..len]);
                key.zeroize();
                if mic != self.body[len..] {
                    keys.failure = Some(failure);
                    return None;
                }
                self.body.truncate(len);
                Some(core::mem::take(&mut self.body))
            }
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "frame_api_legacy_tests.rs"]
mod tests;
