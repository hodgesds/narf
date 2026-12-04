// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! API77 AP software BIP fallback, selected by actual missing BIGTK_TX.
//! This host key/IPN owner never claims a firmware IGTK install receipt.
//! AES-CMAC through the CMAC IGTK owner; BIP-GMAC-128/256 (mac80211
//! wpa.c `ieee80211_crypto_aes_gmac_encrypt`) through `narf_crypto::bip`
//! with the same key ID and 48-bit IPN.
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// A BIP-GMAC key: the suite and its material.
struct Gmac {
    cipher: narf_crypto::bip::Cipher,
    suite: u8,
    key: Zeroizing<[u8; 32]>,
    len: usize,
}

/// The IGTK owner. `.0` carries the key ID and transmit IPN for every
/// suite and the CMAC key for AES-CMAC (zero, unused, for BIP-GMAC).
pub(super) struct Key(narf_crypto::bip_cmac::Igtk, Option<Gmac>);
impl Key {
    pub fn new(id: u8, key: &super::super::security::Key) -> Result<Self, &'static str> {
        use narf_wireless::rsn::{CIPHER_BIP_CMAC_128, CIPHER_BIP_GMAC_128, CIPHER_BIP_GMAC_256};
        let (cmac, gmac) = match key.cipher() {
            CIPHER_BIP_CMAC_128 => (key.material().try_into().unwrap(), None),
            suite @ (CIPHER_BIP_GMAC_128 | CIPHER_BIP_GMAC_256) => {
                let mut material = Zeroizing::new([0; 32]);
                material[..key.material().len()].copy_from_slice(key.material());
                let cipher = if suite == CIPHER_BIP_GMAC_128 {
                    narf_crypto::bip::Cipher::Gmac128
                } else {
                    narf_crypto::bip::Cipher::Gmac256
                };
                (
                    [0; 16],
                    Some(Gmac {
                        cipher,
                        suite,
                        key: material,
                        len: key.material().len(),
                    }),
                )
            }
            _ => return Err("AP software BIP cipher unsupported"),
        };
        narf_crypto::bip_cmac::Igtk::install(cmac, u16::from(id))
            .map(|igtk| Self(igtk, gmac))
            .map_err(|_| "AP software BIP key ID invalid")
    }
    pub fn with_floor(mut self, floor: u64) -> Result<Self, &'static str> {
        if floor >= (1u64 << 48) {
            return Err("AP host BIP initial IPN exceeds48bits");
        }
        self.0.tx_pn = floor;
        Ok(self)
    }
    pub fn sequence(&self) -> [u8; 6] {
        self.0.tx_pn.to_le_bytes()[..6].try_into().unwrap()
    }
    pub fn raise_floor(&mut self, floor: u64) {
        self.0.tx_pn = self.0.tx_pn.max(floor);
    }
    pub fn id(&self) -> u8 {
        self.0.key_id as u8
    }
    /// The RSN suite type of this IGTK.
    pub fn cipher(&self) -> u8 {
        self.1
            .as_ref()
            .map_or(narf_wireless::rsn::CIPHER_BIP_CMAC_128, |gmac| gmac.suite)
    }
    pub fn protect(&mut self, frame: &mut Vec<u8>, own: [u8; 6]) -> Result<(), &'static str> {
        if frame.len() < 26
            || frame[0] & 12 != 0
            || frame[1] & 0xc7 != 0
            || frame[4] & 1 == 0
            || frame[10..16] != own
            || frame[16..22] != own
            || !super::packet::robust(frame[0], &frame[24..])
            || self.0.tx_pn >= (1u64 << 48) - 1
        {
            return Err("AP software BIP physical frame/IPN owner invalid");
        }
        let mut body = frame[24..].to_vec();
        // Reserve once before publication. A failed/abandoned native send
        // burns this IPN; retries retain the already protected same MPDU.
        match &self.1 {
            None => {
                narf_wireless::mfp::protect_outbound(&mut self.0, &frame[..24], &mut body)
                    .map_err(|_| "AP software BIP CMAC failed")?;
            }
            Some(gmac) => {
                narf_crypto::bip::protect_mmie(
                    gmac.cipher,
                    &gmac.key[..gmac.len],
                    self.0.key_id,
                    &mut self.0.tx_pn,
                    &frame[..24],
                    &mut body,
                )
                .map_err(|_| "AP software BIP GMAC failed")?;
            }
        }
        frame.truncate(24);
        frame.extend_from_slice(&body);
        Ok(())
    }
}
impl Drop for Key {
    fn drop(&mut self) {
        self.0.key.zeroize();
        self.0.rx_pn.zeroize();
        self.0.tx_pn.zeroize();
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn frame() -> Vec<u8> {
        let mut frame = alloc::vec![0;26];
        frame[0] = 0xc0;
        frame[4..10].fill(255);
        frame[10..16].fill(2);
        frame[16..22].fill(2);
        frame[24] = 3;
        frame
    }
    fn case() -> Result<(), &'static str> {
        let mut key = Key::new(4, &super::super::super::security::Key::cmac([0x37; 16]))?;
        let mut bad = frame();
        bad[10] = 4;
        if key.protect(&mut bad, [2; 6]).is_ok() || key.0.tx_pn != 0 {
            return Err("AP software BIP consumed PN before exact physical owner admission");
        }
        let mut first = frame();
        key.protect(&mut first, [2; 6])?;
        let mut receiver = narf_wireless::mfp::MfpKeyStore::new();
        receiver.install_active([0x37; 16], 4).unwrap();
        if first[1] & 0x40 != 0
            || first.len() != 44
            || key.0.tx_pn != 1
            || narf_wireless::mfp::verify_inbound(&mut receiver, &first[..24], &first[24..])
                .is_err()
        {
            return Err("AP software BIP did not produce real CMAC/MMIE with clear Protected bit");
        }
        if narf_wireless::mfp::verify_inbound(&mut receiver, &first[..24], &first[24..]).is_ok() {
            return Err("AP software BIP same-IPN management replay admitted");
        }
        let mut second = frame();
        key.protect(&mut second, [2; 6])?;
        let mut tampered = second.clone();
        tampered[24] ^= 1;
        if narf_wireless::mfp::verify_inbound(&mut receiver, &tampered[..24], &tampered[24..])
            .is_ok()
            || receiver.find_by_key_id(4).unwrap().rx_pn != 1
            || narf_wireless::mfp::verify_inbound(&mut receiver, &second[..24], &second[24..])
                .is_err()
            || receiver.find_by_key_id(4).unwrap().rx_pn != 2
            || key.0.tx_pn != 2
        {
            return Err("AP software BIP altered MIC consumed PN or next genuine frame was lost");
        }
        key.0.tx_pn = (1u64 << 48) - 1;
        let mut exhausted = frame();
        if key.protect(&mut exhausted, [2; 6]).is_ok()
            || key.0.tx_pn != (1u64 << 48) - 1
            || exhausted.len() != 26
        {
            return Err("AP software BIP wrapped the 48-bit IPN or emitted after exhaustion");
        }
        Ok(())
    }
    fn smoke_iwl_native_ap_api77_software_bip_has_real_mic_physical_owner_and_nonwrapping_ipn(
    ) -> TestResult {
        match case() {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/gen2/ap",
        smoke_iwl_native_ap_api77_software_bip_has_real_mic_physical_owner_and_nonwrapping_ipn
    );
}
