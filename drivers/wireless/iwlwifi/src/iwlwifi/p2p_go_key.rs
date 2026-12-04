// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Exact GO group transmit PN. Real host CCMP/GCMP uses native encryption
//! bypass; no firmware PN estimate or receive replay floor is reported as
//! GTK RSC. GCMP (IEEE 802.11-2020 12.5.5, mac80211 wpa.c
//! `gcmp_special_blocks`): nonce A2 || PN5..PN0, the CCMP AAD and header,
//! a 16-octet MIC.
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};
const MAX: u64 = (1u64 << 48) - 1;
pub(super) struct Gtk {
    pub id: u8,
    key: Zeroizing<super::security::Key>,
    own: [u8; 6],
    pn: u64,
}
impl Gtk {
    pub fn new(
        id: u8,
        key: &super::security::Key,
        own: [u8; 6],
        floor: u64,
    ) -> Result<Self, &'static str> {
        use narf_wireless::rsn::{CIPHER_CCMP_128, CIPHER_GCMP_128, CIPHER_GCMP_256};
        if id > 3 || floor > MAX || own == [0; 6] || own[0] & 1 != 0 {
            return Err("GO host GTK identity/PN floor invalid");
        }
        if !matches!(
            key.cipher(),
            CIPHER_CCMP_128 | CIPHER_GCMP_128 | CIPHER_GCMP_256
        ) {
            return Err("GO host GTK cipher has no host encapsulation");
        }
        Ok(Self {
            id,
            key: Zeroizing::new(*key),
            own,
            pn: floor,
        })
    }
    /// The RSN suite type of this GTK.
    pub fn cipher(&self) -> u8 {
        self.key.cipher()
    }
    pub fn sequence(&self) -> [u8; 6] {
        self.pn.to_le_bytes()[..6].try_into().unwrap()
    }
    pub fn raise_floor(&mut self, floor: u64) {
        self.pn = self.pn.max(floor);
    }
    pub fn protect(&mut self, frame: &mut Vec<u8>, header: usize) -> Result<(), &'static str> {
        if !matches!(header, 24 | 26)
            || frame.len() < header + 8
            || !matches!(frame[0], 8 | 0x88)
            || frame[1] & 0xc7 != 0x42
            || frame[4] & 1 == 0
            || frame[10..16] != self.own
            || frame[22] & 15 != 0
            || (header == 26) != (frame[0] == 0x88)
            || header == 26 && (frame[24] & 0xf8 != 0 || frame[25] != 0)
            || self.pn >= MAX
        {
            return Err("GO host CCMP physical group/PN owner invalid");
        }
        // Reserve before encryption/publication. Failure or cancellation
        // consumes this PN; a retry of a posted MPDU keeps its wire bytes.
        self.pn += 1;
        let aad = narf_wireless::ccmp::build_aad(&frame[..header]);
        let mut body = frame[header..].to_vec();
        let mic: Vec<u8> = if self.key.cipher() == narf_wireless::rsn::CIPHER_CCMP_128 {
            let priority = if header == 26 { frame[24] & 7 } else { 0 };
            let nonce = narf_wireless::ccmp::build_nonce(priority, false, &self.own, self.pn);
            let key: &[u8; 16] = self.key.material().try_into().unwrap();
            narf_crypto::aes_ccm::seal(key, &nonce, &aad, &mut body)
                .map_err(|_| "GO host CCMP encryption failed")?
                .to_vec()
        } else {
            let nonce = gcmp_nonce(&self.own, self.pn);
            narf_crypto::gcm::seal(self.key.material(), &nonce, &aad, &mut body)
                .map_err(|_| "GO host GCMP encryption failed")?
                .to_vec()
        };
        frame.truncate(header);
        frame.extend_from_slice(&narf_wireless::ccmp::build_ccmp_header(self.pn, self.id));
        frame.extend_from_slice(&body);
        frame.extend_from_slice(&mic);
        Ok(())
    }
}
/// The GCMP nonce: A2 then the 48-bit PN, most significant octet first.
pub(super) fn gcmp_nonce(a2: &[u8; 6], pn: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[..6].copy_from_slice(a2);
    nonce[6..].copy_from_slice(&pn.to_be_bytes()[2..]);
    nonce
}
impl Drop for Gtk {
    fn drop(&mut self) {
        self.pn.zeroize();
    }
}
