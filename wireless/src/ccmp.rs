// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/mac80211/wpa.c (ieee80211_crypto_
// ccmp_encrypt / _decrypt with IEEE80211_CCMP_256_MIC_LEN), net/mac80211/
// key.c.
// Linux kernel credits: see LICENSES.md.

//! AES-CCMP — CTR-with-CBC-MAC frame encryption (clean-room).
//!
//! Spec: IEEE Std 802.11-2020 §12.5.3 (CCMP). Public IEEE document.
//!   <https://standards.ieee.org/ieee/802.11/7028/>
//! AAD masking cross-checked against Linux mac80211/wpa.c::ccmp_gcmp_aad.
//!
//! CCMP is the WPA2 (and WPA3-Personal-Compatibility) data-frame
//! cipher. Each MPDU carries an 8-byte CCMP header in front of the
//! frame body and an 8-byte MIC at the tail. The cipher's block
//! primitive is AES-128 in CCM mode (RFC 3610) with the 802.11-
//! specific nonce + AAD construction this module owns.
//!   <https://datatracker.ietf.org/doc/html/rfc3610>
//!
//! ## CCMP header layout (§12.5.3.2)
//!
//! ```text
//!   0..1: PN0, PN1               (low 16 bits of packet number, LE)
//!   2:    Reserved                0
//!   3:    KeyID octet            (bits 0..4 reserved, 5 ExtIV=1, 6..7 KeyID)
//!   4..7: PN2, PN3, PN4, PN5     (high 32 bits of packet number, LE)
//! ```
//!
//! ## Nonce (§12.5.3.3.4)
//!
//! ```text
//!   0:    Nonce Flags
//!           bit 0..3: priority (TID, 0 for non-QoS)
//!           bit 4:    Management (1 if mgmt frame)
//!           bits 5..7: Reserved
//!   1..7: A2 — transmitter MAC address (6 bytes)
//!   7..13: PN — packet number, BIG-ENDIAN per §12.5.3.3.4
//! ```
//!
//! Total nonce = 13 bytes.
//!
//! ## AAD (§12.5.3.3.3)
//!
//! Build from the MPDU header — masking out the muted fields per
//! the spec table:
//! - Data FC[Subtype bits 4..6] zeroed; QoS indicator preserved
//! - FC[Retry, PowerMgmt, MoreData] cleared; Protected set
//! - QoS FC[Order] cleared (HT Control is not included)
//! - Duration excluded
//! - SeqCtrl[FragNum] preserved, [SeqNum] cleared
//! - QoS Control field's TID (4 bits) preserved, rest cleared
//!
//! AAD length is either 22 (no Address4 / no QoS), 24 (with QoS),
//! 28 (with Address4), or 30 (with both).
//!
//! ## CCMP-256 (§12.5.3, selector 00-0F-AC:10)
//!
//! The same header, nonce and AAD with a 256-bit temporal key and a
//! 16-octet MIC. [`protect`] / [`unprotect`] take an [`AesCcm`] backend
//! for CCMP-128 keys; [`protect_tk`] / [`unprotect_tk`] take a [`Tk`] of
//! either [`Suite`] and run `narf_crypto::aes_ccm` directly, as
//! mac80211's software CCMP does for both suites.

use alloc::vec::Vec;

/// CCMP header byte length.
pub const CCMP_HDR_LEN: usize = 8;
/// CCMP MIC byte length.
pub const CCMP_MIC_LEN: usize = 8;
/// Nonce length per §12.5.3.3.4.
pub const CCMP_NONCE_LEN: usize = 13;
/// CCMP-256 MIC byte length (mac80211 `IEEE80211_CCMP_256_MIC_LEN`).
pub const CCMP_256_MIC_LEN: usize = 16;

/// A CCMP cipher suite (IEEE 802.11-2020 Table 9-149).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Suite {
    /// CCMP-128, 00-0F-AC:4.
    Ccmp128,
    /// CCMP-256, 00-0F-AC:10.
    Ccmp256,
}

impl Suite {
    /// The suite of a cfg80211 cipher selector (`WLAN_CIPHER_SUITE_*`).
    pub const fn from_cipher_suite(selector: u32) -> Option<Self> {
        match selector {
            crate::CIPHER_SUITE_CCMP => Some(Self::Ccmp128),
            crate::CIPHER_SUITE_CCMP_256 => Some(Self::Ccmp256),
            _ => None,
        }
    }
    /// The suite of an RSN element suite type (`rsn::CIPHER_*`).
    pub const fn from_rsn_type(suite_type: u8) -> Option<Self> {
        match suite_type {
            crate::rsn::CIPHER_CCMP_128 => Some(Self::Ccmp128),
            crate::rsn::CIPHER_CCMP_256 => Some(Self::Ccmp256),
            _ => None,
        }
    }
    /// The cfg80211 cipher selector.
    pub const fn cipher_suite(self) -> u32 {
        match self {
            Self::Ccmp128 => crate::CIPHER_SUITE_CCMP,
            Self::Ccmp256 => crate::CIPHER_SUITE_CCMP_256,
        }
    }
    /// Temporal key length in octets.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Ccmp128 => 16,
            Self::Ccmp256 => 32,
        }
    }
    /// MIC length in octets.
    pub const fn mic_len(self) -> usize {
        match self {
            Self::Ccmp128 => CCMP_MIC_LEN,
            Self::Ccmp256 => CCMP_256_MIC_LEN,
        }
    }
}

/// A borrowed CCMP temporal key; its length fixes the [`Suite`].
#[derive(Copy, Clone)]
pub enum Tk<'a> {
    Ccmp128(&'a [u8; 16]),
    Ccmp256(&'a [u8; 32]),
}

/// Redacted: the key material.
impl core::fmt::Debug for Tk<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Tk").field(&self.suite()).finish()
    }
}

impl<'a> Tk<'a> {
    /// `key` as a temporal key of `suite`; `None` when its length is not
    /// the suite's.
    pub fn new(suite: Suite, key: &'a [u8]) -> Option<Self> {
        match suite {
            Suite::Ccmp128 => key.try_into().ok().map(Self::Ccmp128),
            Suite::Ccmp256 => key.try_into().ok().map(Self::Ccmp256),
        }
    }
    pub const fn suite(&self) -> Suite {
        match self {
            Self::Ccmp128(_) => Suite::Ccmp128,
            Self::Ccmp256(_) => Suite::Ccmp256,
        }
    }
}

/// Errors from the CCMP path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CcmpError {
    /// Frame body was too short to carry a CCMP header + MIC.
    TooShort,
    /// Frame body exceeded the CCM message-length bound (the
    /// two-octet length encoding caps a seal at 65535 bytes).
    TooLong,
    /// CCMP header had ExtIV=0 (= TKIP / unencrypted, not CCMP).
    NotEncrypted,
    /// AES-CCM decryption rejected the MIC.
    AuthFailed,
    /// Packet number didn't strictly increase — replay attack
    /// suspected (§12.5.3.4.4).
    Replay,
}

/// AES-CCM primitive — caller plugs in the actual AES-128-CCM
/// implementation (production wires through `narf-crypto`; test
/// stubs return deterministic blocks).
pub trait AesCcm {
    /// AES-128-CCM encrypt-and-tag.
    /// `nonce` is exactly `CCMP_NONCE_LEN` bytes; `tag` returned
    /// is `CCMP_MIC_LEN` bytes. Fallible like `decrypt`: a backend
    /// that refuses to seal (e.g. body beyond the CCM length
    /// bound) returns `Err` and leaves `plaintext` unmodified.
    fn encrypt(
        &self,
        key: &[u8; 16],
        nonce: &[u8; CCMP_NONCE_LEN],
        aad: &[u8],
        plaintext: &mut [u8],
    ) -> Result<[u8; CCMP_MIC_LEN], CcmpError>;

    /// AES-128-CCM decrypt-and-verify. Returns `Ok` if the tag
    /// matches; the ciphertext slice is mutated to plaintext on
    /// success and left as-is on failure.
    fn decrypt(
        &self,
        key: &[u8; 16],
        nonce: &[u8; CCMP_NONCE_LEN],
        aad: &[u8],
        ciphertext: &mut [u8],
        tag: &[u8; CCMP_MIC_LEN],
    ) -> Result<(), CcmpError>;
}

/// The cipher behind `protect_inner` / `unprotect_inner`: a caller's
/// CCMP-128 backend, or `narf_crypto::aes_ccm` for a [`Tk`].
#[derive(Copy, Clone)]
enum Cipher<'a> {
    Backend(&'a dyn AesCcm, &'a [u8; 16]),
    Tk(Tk<'a>),
}

fn crypto_error(error: narf_crypto::aes_ccm::Error) -> CcmpError {
    match error {
        narf_crypto::aes_ccm::Error::Length => CcmpError::TooLong,
        narf_crypto::aes_ccm::Error::Authentication => CcmpError::AuthFailed,
    }
}

impl Cipher<'_> {
    fn mic_len(self) -> usize {
        match self {
            Self::Backend(..) => CCMP_MIC_LEN,
            Self::Tk(tk) => tk.suite().mic_len(),
        }
    }
    /// Seal; the MIC is the first [`Self::mic_len`] octets.
    fn seal(
        self,
        nonce: &[u8; CCMP_NONCE_LEN],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<[u8; CCMP_256_MIC_LEN], CcmpError> {
        let mut mic = [0u8; CCMP_256_MIC_LEN];
        match self {
            Self::Backend(aes, key) => {
                mic[..CCMP_MIC_LEN].copy_from_slice(&aes.encrypt(key, nonce, aad, body)?);
            }
            Self::Tk(Tk::Ccmp128(key)) => {
                let tag =
                    narf_crypto::aes_ccm::seal(key, nonce, aad, body).map_err(crypto_error)?;
                mic[..CCMP_MIC_LEN].copy_from_slice(&tag);
            }
            Self::Tk(Tk::Ccmp256(key)) => {
                mic =
                    narf_crypto::aes_ccm::seal_256(key, nonce, aad, body).map_err(crypto_error)?;
            }
        }
        Ok(mic)
    }
    /// Verify `mic` ([`Self::mic_len`] octets) and decrypt in place.
    fn open(
        self,
        nonce: &[u8; CCMP_NONCE_LEN],
        aad: &[u8],
        body: &mut [u8],
        mic: &[u8],
    ) -> Result<(), CcmpError> {
        match self {
            Self::Backend(aes, key) => {
                let tag: &[u8; CCMP_MIC_LEN] = mic.try_into().map_err(|_| CcmpError::TooShort)?;
                aes.decrypt(key, nonce, aad, body, tag)
            }
            Self::Tk(Tk::Ccmp128(key)) => {
                let tag: &[u8; CCMP_MIC_LEN] = mic.try_into().map_err(|_| CcmpError::TooShort)?;
                narf_crypto::aes_ccm::open(key, nonce, aad, body, tag)
                    .map_err(|_| CcmpError::AuthFailed)
            }
            Self::Tk(Tk::Ccmp256(key)) => {
                let tag: &[u8; CCMP_256_MIC_LEN] =
                    mic.try_into().map_err(|_| CcmpError::TooShort)?;
                narf_crypto::aes_ccm::open_256(key, nonce, aad, body, tag)
                    .map_err(|_| CcmpError::AuthFailed)
            }
        }
    }
}

/// Build a CCMP header for `(packet_number, key_id)`.
pub fn build_ccmp_header(pn: u64, key_id: u8) -> [u8; CCMP_HDR_LEN] {
    let mut hdr = [0u8; CCMP_HDR_LEN];
    let pn = pn & 0x0000_FFFF_FFFF_FFFF; // 48-bit
    hdr[0] = (pn & 0xFF) as u8;
    hdr[1] = ((pn >> 8) & 0xFF) as u8;
    hdr[2] = 0; // Reserved
    hdr[3] = (1 << 5) | ((key_id & 0x3) << 6); // ExtIV=1
    hdr[4] = ((pn >> 16) & 0xFF) as u8;
    hdr[5] = ((pn >> 24) & 0xFF) as u8;
    hdr[6] = ((pn >> 32) & 0xFF) as u8;
    hdr[7] = ((pn >> 40) & 0xFF) as u8;
    hdr
}

/// Decode a CCMP header. Returns `(packet_number, key_id)`. Fails
/// if ExtIV bit is clear (means the frame isn't CCMP-encrypted).
pub fn decode_ccmp_header(hdr: &[u8; CCMP_HDR_LEN]) -> Result<(u64, u8), CcmpError> {
    if hdr[3] & (1 << 5) == 0 {
        return Err(CcmpError::NotEncrypted);
    }
    let pn = (hdr[0] as u64)
        | ((hdr[1] as u64) << 8)
        | ((hdr[4] as u64) << 16)
        | ((hdr[5] as u64) << 24)
        | ((hdr[6] as u64) << 32)
        | ((hdr[7] as u64) << 40);
    let key_id = (hdr[3] >> 6) & 0x3;
    Ok((pn, key_id))
}

/// Build the CCMP nonce per §12.5.3.3.4.
///
/// `priority` is the QoS TID (or 0 for non-QoS). `mgmt` is `true`
/// for management frames. `a2` is the transmitter MAC.
pub fn build_nonce(priority: u8, mgmt: bool, a2: &[u8; 6], pn: u64) -> [u8; CCMP_NONCE_LEN] {
    let mut nonce = [0u8; CCMP_NONCE_LEN];
    nonce[0] = (priority & 0x0F) | ((mgmt as u8) << 4);
    nonce[1..7].copy_from_slice(a2);
    // PN is big-endian within the nonce per the spec.
    let pn = pn & 0x0000_FFFF_FFFF_FFFF;
    nonce[7] = ((pn >> 40) & 0xFF) as u8;
    nonce[8] = ((pn >> 32) & 0xFF) as u8;
    nonce[9] = ((pn >> 24) & 0xFF) as u8;
    nonce[10] = ((pn >> 16) & 0xFF) as u8;
    nonce[11] = ((pn >> 8) & 0xFF) as u8;
    nonce[12] = (pn & 0xFF) as u8;
    nonce
}

/// Build the AAD for an MPDU header per §12.5.3.3.3. Masks the
/// muted bits in Frame Control + Duration + SeqCtrl per the spec.
///
/// `mac_header` must be the contiguous 802.11 header (before the
/// CCMP header / frame body). Returns the AAD (length 22..=30
/// depending on Address4 / QoS presence).
pub fn build_aad(mac_header: &[u8]) -> Vec<u8> {
    build_aad_inner(mac_header, false)
}

/// `build_aad` for a pairwise association that negotiated SPP A-MSDU
/// (both RSNEs set RSN Capabilities bit10, IEEE802.11-2020 9.4.2.24.4).
/// Then 12.5.3.3.3 keeps the QoS Control A-MSDU Present bit (bit7) in the
/// AAD alongside the TID, as Linux mac80211/wpa.c::ccmp_gcmp_aad does with
/// `spp_amsdu`. Frames without A-MSDU Present produce the same AAD as
/// `build_aad`.
pub fn build_aad_spp_amsdu(mac_header: &[u8]) -> Vec<u8> {
    build_aad_inner(mac_header, true)
}

fn build_aad_inner(mac_header: &[u8], spp_amsdu: bool) -> Vec<u8> {
    if mac_header.len() < 24 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(mac_header.len());

    // Frame Control with muted bits zeroed (§12.5.3.3.3).
    let fc_lo = mac_header[0];
    let fc_hi = mac_header[1];
    let data = (fc_lo >> 2) & 3 == 2;
    let management = (fc_lo >> 2) & 3 == 0;
    let qos = data && fc_lo & 0x80 != 0;
    // Preserve management subtype; mute data subtype bits 4..6 only.
    // The QoS indicator remains authenticated. Protected is always set;
    // Retry/PM/MoreData and (for QoS) Order are mutable on retransmission.
    out.push(if management { fc_lo } else { fc_lo & !0x70 });
    out.push((fc_hi & !0x38 | 0x40) & if qos { !0x80 } else { 0xff });
    // Per IEEE 802.11-2020 §12.5.3.3.3, AAD construction skips
    // the Duration/ID field — it goes straight from FC to A1.
    // (Earlier versions of this driver inserted two zero bytes
    // for Duration; that produced a 24-byte AAD that wouldn't
    // round-trip with any conformant peer.)
    // Address1, 2, 3 — copied as-is.
    out.extend_from_slice(&mac_header[4..22]);
    // SeqCtrl: keep FragNum (low 4 bits of byte 22), zero SeqNum (rest).
    out.push(mac_header[22] & 0x0F);
    out.push(0);

    // If a 4th address is present (ToDS=FromDS=1), include 6 bytes.
    let to_ds = (fc_hi & 0x01) != 0;
    let from_ds = (fc_hi & 0x02) != 0;
    let has_addr4 = to_ds && from_ds;
    let header_offset = if has_addr4 { 30 } else { 24 };
    if has_addr4 && mac_header.len() >= 30 {
        out.extend_from_slice(&mac_header[24..30]);
    }

    // QoS frames (subtype with bit 3 set in the data-frame range)
    // append the 2-byte QoS Control field with all bits zeroed
    // except the TID nibble (bits 0..3).
    // Type=Data (FC[0] bits 2..3 == 0b10) and bit 7 of FC[0] is the
    // QoS-data subtype indicator (subtype 0x8..=0xF for QoS data).
    if qos && mac_header.len() >= header_offset + 2 {
        let mask = if spp_amsdu { 0x8F } else { 0x0F };
        let qos_lo = mac_header[header_offset] & mask; // TID (+ SPP A-MSDU Present)
        out.push(qos_lo);
        out.push(0);
    }

    out
}

// ── Replay tracker (§12.5.3.4.4) ──────────────────────────────────

/// Per-key replay window. Production should track a window of 16
/// PNs to allow out-of-order delivery; today we enforce strict
/// monotonic-increase, which is conservative + simpler.
#[derive(Copy, Clone, Debug, Default)]
pub struct ReplayWindow {
    pub last_seen_pn: u64,
}

impl ReplayWindow {
    /// Validate `pn`. Returns `Err(CcmpError::Replay)` if `pn` is
    /// not strictly greater than the last accepted.
    pub fn check(&mut self, pn: u64) -> Result<(), CcmpError> {
        if pn <= self.last_seen_pn {
            return Err(CcmpError::Replay);
        }
        self.last_seen_pn = pn;
        Ok(())
    }
}

// ── End-to-end protect / unprotect ────────────────────────────────

/// Encrypt + tag a frame body in place. Caller hands in:
/// - `mac_header`: the unencrypted 802.11 MAC header (24..=30 bytes).
/// - `key`: the 16-byte temporal key (TK from PTK).
/// - `pn`: the packet number to use (caller increments per frame).
/// - `key_id`: 0..=3.
/// - `priority` / `mgmt`: nonce inputs.
/// - `body`: the plaintext frame body, mutated in-place to ciphertext.
///
/// Returns the on-the-wire layout: `[ccmp_header || ciphertext || mic]`.
/// A backend seal refusal propagates as `Err` (e.g. `CcmpError::TooLong`
/// for a body beyond the CCM length bound) with `body` left unmodified.
#[allow(clippy::too_many_arguments)] // CCMP requires all 8 protocol inputs; no natural grouping
pub fn protect(
    aes: &dyn AesCcm,
    mac_header: &[u8],
    key: &[u8; 16],
    pn: u64,
    key_id: u8,
    priority: u8,
    mgmt: bool,
    body: &mut [u8],
) -> Result<Vec<u8>, CcmpError> {
    protect_inner(
        Cipher::Backend(aes, key),
        mac_header,
        pn,
        key_id,
        priority,
        mgmt,
        false,
        body,
    )
}

/// `protect` for a DATA frame of an SPP A-MSDU association; the AAD comes
/// from `build_aad_spp_amsdu`.
pub fn protect_spp_amsdu(
    aes: &dyn AesCcm,
    mac_header: &[u8],
    key: &[u8; 16],
    pn: u64,
    key_id: u8,
    priority: u8,
    body: &mut [u8],
) -> Result<Vec<u8>, CcmpError> {
    protect_inner(
        Cipher::Backend(aes, key),
        mac_header,
        pn,
        key_id,
        priority,
        false,
        true,
        body,
    )
}

/// [`protect`] for a temporal key of either [`Suite`] (CCMP-256 appends a
/// 16-octet MIC), on `narf_crypto::aes_ccm`.
pub fn protect_tk(
    tk: Tk<'_>,
    mac_header: &[u8],
    pn: u64,
    key_id: u8,
    priority: u8,
    mgmt: bool,
    body: &mut [u8],
) -> Result<Vec<u8>, CcmpError> {
    protect_inner(
        Cipher::Tk(tk),
        mac_header,
        pn,
        key_id,
        priority,
        mgmt,
        false,
        body,
    )
}

/// [`protect_spp_amsdu`] for a temporal key of either [`Suite`].
pub fn protect_tk_spp_amsdu(
    tk: Tk<'_>,
    mac_header: &[u8],
    pn: u64,
    key_id: u8,
    priority: u8,
    body: &mut [u8],
) -> Result<Vec<u8>, CcmpError> {
    protect_inner(
        Cipher::Tk(tk),
        mac_header,
        pn,
        key_id,
        priority,
        false,
        true,
        body,
    )
}

#[allow(clippy::too_many_arguments)] // `protect` plus the SPP AAD selector
fn protect_inner(
    cipher: Cipher<'_>,
    mac_header: &[u8],
    pn: u64,
    key_id: u8,
    priority: u8,
    mgmt: bool,
    spp_amsdu: bool,
    body: &mut [u8],
) -> Result<Vec<u8>, CcmpError> {
    let hdr = build_ccmp_header(pn, key_id);
    let nonce = build_nonce(priority, mgmt, mac_header_a2(mac_header), pn);
    let aad = build_aad_inner(mac_header, spp_amsdu);
    let mic_len = cipher.mic_len();
    let mic = cipher.seal(&nonce, &aad, body)?;
    let mut out = Vec::with_capacity(CCMP_HDR_LEN + body.len() + mic_len);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(body);
    out.extend_from_slice(&mic[..mic_len]);
    Ok(out)
}

/// Decrypt + verify an on-the-wire CCMP frame body. `protected` is
/// `[ccmp_header || ciphertext || mic]`. On success the mutated
/// plaintext is returned. Authentication failure leaves ciphertext and replay
/// state unchanged; the backend must honor AesCcm's verify-before-mutation
/// contract. The caller validates complete MAC header shape, key ID and PN
/// range, and provides a separate replay tracker per key / receiver TID.
pub fn unprotect(
    aes: &dyn AesCcm,
    mac_header: &[u8],
    key: &[u8; 16],
    priority: u8,
    mgmt: bool,
    replay: &mut ReplayWindow,
    protected: &mut [u8],
) -> Result<Vec<u8>, CcmpError> {
    unprotect_inner(
        Cipher::Backend(aes, key),
        mac_header,
        priority,
        mgmt,
        false,
        replay,
        protected,
    )
}

/// `unprotect` for a DATA frame of an SPP A-MSDU association.
pub fn unprotect_spp_amsdu(
    aes: &dyn AesCcm,
    mac_header: &[u8],
    key: &[u8; 16],
    priority: u8,
    replay: &mut ReplayWindow,
    protected: &mut [u8],
) -> Result<Vec<u8>, CcmpError> {
    unprotect_inner(
        Cipher::Backend(aes, key),
        mac_header,
        priority,
        false,
        true,
        replay,
        protected,
    )
}

/// [`unprotect`] for a temporal key of either [`Suite`]: `protected` is
/// `[ccmp_header || ciphertext || mic]` with the suite's MIC length.
pub fn unprotect_tk(
    tk: Tk<'_>,
    mac_header: &[u8],
    priority: u8,
    mgmt: bool,
    replay: &mut ReplayWindow,
    protected: &mut [u8],
) -> Result<Vec<u8>, CcmpError> {
    unprotect_inner(
        Cipher::Tk(tk),
        mac_header,
        priority,
        mgmt,
        false,
        replay,
        protected,
    )
}

/// [`unprotect_spp_amsdu`] for a temporal key of either [`Suite`].
pub fn unprotect_tk_spp_amsdu(
    tk: Tk<'_>,
    mac_header: &[u8],
    priority: u8,
    replay: &mut ReplayWindow,
    protected: &mut [u8],
) -> Result<Vec<u8>, CcmpError> {
    unprotect_inner(
        Cipher::Tk(tk),
        mac_header,
        priority,
        false,
        true,
        replay,
        protected,
    )
}

#[allow(clippy::too_many_arguments)] // `unprotect` plus the SPP AAD selector
fn unprotect_inner(
    cipher: Cipher<'_>,
    mac_header: &[u8],
    priority: u8,
    mgmt: bool,
    spp_amsdu: bool,
    replay: &mut ReplayWindow,
    protected: &mut [u8],
) -> Result<Vec<u8>, CcmpError> {
    let mic_len = cipher.mic_len();
    if protected.len() < CCMP_HDR_LEN + mic_len {
        return Err(CcmpError::TooShort);
    }
    let hdr_bytes: [u8; CCMP_HDR_LEN] = protected[..CCMP_HDR_LEN]
        .try_into()
        .map_err(|_| CcmpError::TooShort)?;
    let (pn, _key_id) = decode_ccmp_header(&hdr_bytes)?;
    // A forged high PN must not advance the accepted replay state.
    let mut candidate = *replay;
    candidate.check(pn)?;

    let nonce = build_nonce(priority, mgmt, mac_header_a2(mac_header), pn);
    let aad = build_aad_inner(mac_header, spp_amsdu);
    let body_len = protected.len() - CCMP_HDR_LEN - mic_len;
    let (head, mic) = protected.split_at_mut(CCMP_HDR_LEN + body_len);
    let body = &mut head[CCMP_HDR_LEN..];
    cipher.open(&nonce, &aad, body, mic)?;
    *replay = candidate;
    Ok(body.to_vec())
}

fn mac_header_a2(mac_header: &[u8]) -> &[u8; 6] {
    // §9.2.4: Address2 (TA) is at offset 10..16.
    let arr: &[u8; 6] = mac_header[10..16]
        .try_into()
        .expect("mac header < 16 bytes");
    arr
}

#[cfg(feature = "kernel-test")]
#[path = "ccmp_tests.rs"]
mod tests;
