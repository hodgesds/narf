// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/mac80211/aes_ccm.h,
// net/mac80211/wpa.c (CCMP and CCMP-256), crypto/ccm.c.
// Linux kernel credits: see LICENSES.md.

//! AES-CCM for 802.11 CCMP: 13-byte nonce, L=2. CCMP-128 is AES-128 with
//! an 8-byte MIC ([`seal`] / [`open`]); CCMP-256 is AES-256 with a
//! 16-byte MIC ([`seal_256`] / [`open_256`], IEEE 802.11-2020 §12.5.3,
//! mac80211's `IEEE80211_CCMP_256_MIC_LEN`).
//! Formatting and authentication follow RFC 3610 §2.1–2.6 directly:
//! <https://www.rfc-editor.org/rfc/rfc3610.html#section-2>.
//! AES-NI (x86_64) or the ARMv8 Crypto Extensions (aarch64) run it where
//! the CPU has them; otherwise the portable library AES
//! (`crate::aes_lib`). Callers own nonce uniqueness and commit replay
//! state only after open succeeds.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::aes_lib::Aes;

pub const NONCE_LEN: usize = 13;
/// The CCMP-128 MIC length.
pub const TAG_LEN: usize = 8;
/// The CCMP-256 MIC length.
pub const TAG_LEN_256: usize = 16;
pub const MAX_MESSAGE_LEN: usize = u16::MAX as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    Authentication,
}

/// CCMP-128: seal in place and return the detached tag. A nonce must
/// never be reused with the same key; callers must refuse 48-bit CCMP PN
/// exhaustion.
pub fn seal(
    key: &[u8; 16],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
) -> Result<[u8; TAG_LEN], Error> {
    let t = seal_with(key, nonce, aad, body, TAG_LEN)?;
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&t[..TAG_LEN]);
    Ok(tag)
}

/// CCMP-128: authenticate and open, committing plaintext only after MIC
/// verification. Every error leaves caller ciphertext unchanged;
/// temporary plaintext is zeroized on either path. Replay/PN state
/// remains entirely caller-owned.
pub fn open(
    key: &[u8; 16],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Error> {
    open_with(key, nonce, aad, body, tag)
}

/// CCMP-256 (AES-256, 16-byte MIC): [`seal`]'s contract.
pub fn seal_256(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
) -> Result<[u8; TAG_LEN_256], Error> {
    seal_with(key, nonce, aad, body, TAG_LEN_256)
}

/// CCMP-256 (AES-256, 16-byte MIC): [`open`]'s contract.
pub fn open_256(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8; TAG_LEN_256],
) -> Result<(), Error> {
    open_with(key, nonce, aad, body, tag)
}

/// Seal under a 16- or 32-byte key; the tag is the first `tag_len`
/// bytes of the result.
fn seal_with(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
    tag_len: usize,
) -> Result<[u8; 16], Error> {
    validate(body.len())?;
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    if let Some(tag) = crate::arch::x86_64::ccmp_seal(key, nonce, aad, body, tag_len) {
        return Ok(tag);
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(tag) = crate::arch::aarch64::aes_ccm13_seal(key, nonce, aad, body, tag_len) {
        return Ok(tag);
    }
    let cipher = portable(key);
    let tag = authenticate(&cipher, nonce, aad, body, tag_len);
    crypt(&cipher, nonce, body);
    Ok(tag)
}

/// Open under a 16- or 32-byte key and a `tag.len()`-byte tag.
fn open_with(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8],
) -> Result<(), Error> {
    validate(body.len())?;
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    if let Some(ok) = crate::arch::x86_64::ccmp_open(key, nonce, aad, body, tag) {
        return if ok {
            Ok(())
        } else {
            Err(Error::Authentication)
        };
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(ok) = crate::arch::aarch64::aes_ccm13_open(key, nonce, aad, body, tag) {
        return if ok {
            Ok(())
        } else {
            Err(Error::Authentication)
        };
    }
    let cipher = portable(key);
    let mut plaintext = Zeroizing::new(body.to_vec());
    crypt(&cipher, nonce, &mut plaintext);
    let expected = Zeroizing::new(authenticate(&cipher, nonce, aad, &plaintext, tag.len()));
    if !bool::from(expected[..tag.len()].ct_eq(tag)) {
        return Err(Error::Authentication);
    }
    body.copy_from_slice(&plaintext);
    Ok(())
}

/// The portable cipher for a key the public functions have typed as 16
/// or 32 bytes.
fn portable(key: &[u8]) -> Aes {
    Aes::portable(key).unwrap_or_else(|| unreachable!("CCMP keys are 16 or 32 bytes"))
}

fn validate(length: usize) -> Result<(), Error> {
    if length > MAX_MESSAGE_LEN {
        Err(Error::Length)
    } else {
        Ok(())
    }
}

struct Mac<'a> {
    cipher: &'a Aes,
    state: Zeroizing<[u8; 16]>,
    block: Zeroizing<[u8; 16]>,
    used: usize,
}
impl<'a> Mac<'a> {
    fn new(cipher: &'a Aes) -> Self {
        Self {
            cipher,
            state: Zeroizing::new([0; 16]),
            block: Zeroizing::new([0; 16]),
            used: 0,
        }
    }
    fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.block[self.used] = byte;
            self.used += 1;
            if self.used == 16 {
                self.pad();
            }
        }
    }
    /// AAD and payload are padded independently. An aligned/empty input
    /// contributes no extra all-zero block (RFC 3610 §2.2).
    fn pad(&mut self) {
        if self.used == 0 {
            return;
        }
        for (state, block) in self.state.iter_mut().zip(self.block.iter()) {
            *state ^= *block;
        }
        self.cipher.encrypt_block(&mut self.state);
        self.block.zeroize();
        self.used = 0;
    }
}
/// The CCM tag `T XOR S_0`; only the first `tag_len` bytes are the MIC.
fn authenticate(
    cipher: &Aes,
    nonce: &[u8; 13],
    aad: &[u8],
    body: &[u8],
    tag_len: usize,
) -> [u8; 16] {
    let mut first = [0u8; 16];
    // Flags: Adata, M' = (M - 2) / 2 (3 for CCMP-128, 7 for CCMP-256),
    // L' = L - 1 = 1.
    first[0] = (((tag_len as u8 - 2) / 2) << 3) | 1 | if aad.is_empty() { 0 } else { 0x40 };
    first[1..14].copy_from_slice(nonce);
    first[14..].copy_from_slice(&(body.len() as u16).to_be_bytes());
    let mut mac = Mac::new(cipher);
    mac.update(&first);
    if !aad.is_empty() {
        // RFC 3610 §2.2 encodes each associated-data length unambiguously.
        if aad.len() < 0xff00 {
            mac.update(&(aad.len() as u16).to_be_bytes());
        } else if aad.len() <= u32::MAX as usize {
            mac.update(&[0xff, 0xfe]);
            mac.update(&(aad.len() as u32).to_be_bytes());
        } else {
            mac.update(&[0xff, 0xff]);
            mac.update(&(aad.len() as u64).to_be_bytes());
        }
        mac.update(aad);
        mac.pad();
    }
    mac.update(body);
    mac.pad();
    let stream = counter(cipher, nonce, 0);
    let mut tag = [0u8; 16];
    for ((out, state), stream) in tag
        .iter_mut()
        .zip(mac.state.iter())
        .zip(stream.iter())
        .take(tag_len)
    {
        *out = *state ^ *stream;
    }
    tag
}
fn counter(cipher: &Aes, nonce: &[u8; 13], index: u16) -> Zeroizing<[u8; 16]> {
    let mut block = Zeroizing::new([0u8; 16]);
    block[0] = 1; // L'=1, all reserved/tag/Adata bits clear.
    block[1..14].copy_from_slice(nonce);
    block[14..].copy_from_slice(&index.to_be_bytes());
    cipher.encrypt_block(&mut block);
    block
}
fn crypt(cipher: &Aes, nonce: &[u8; 13], bytes: &mut [u8]) {
    // MAX_MESSAGE_LEN bounds this to 4096 blocks; the counter cannot wrap.
    for (index, chunk) in bytes.chunks_mut(16).enumerate() {
        let stream = counter(cipher, nonce, (index + 1) as u16);
        for (byte, key) in chunk.iter_mut().zip(stream.iter()) {
            *byte ^= *key;
        }
    }
}

#[path = "aes_ccm_tests.rs"]
mod tests;
