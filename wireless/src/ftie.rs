// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! 802.11r MDIE/FTIE codecs (#4068 remainder).
//!
//! Roaming assistance codecs and candidate policy landed; host
//! FT reassociation still needs the Mobility Domain and Fast
//! BSS Transition elements (802.11 §9.4.2.48/49). This module
//! encodes/decodes MDIE (MDID + FT capability/policy) and FTIE
//! (MIC control, MIC, ANonce, SNonce, subelements including
//! R0KH-ID/R1KH-ID), with the length validation a parser must do
//! before trusting either. PMK-R0/R1 derivation and the FT
//! reassociation exchange remain the remainder.

use alloc::vec::Vec;

/// MDIE element ID.
pub const EID_MDIE: u8 = 54;
/// FTIE element ID.
pub const EID_FTIE: u8 = 55;
/// FTIE subelement: R1KH-ID.
pub const SUB_R1KH_ID: u8 = 1;
/// FTIE subelement: GTK.
pub const SUB_GTK: u8 = 2;
/// FTIE subelement: R0KH-ID.
pub const SUB_R0KH_ID: u8 = 3;
/// FTIE subelement: IGTK.
pub const SUB_IGTK: u8 = 4;

/// Mobility Domain element body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mdie {
    /// Mobility domain identifier.
    pub mdid: u16,
    /// FT capability and policy byte (bit 0 FT-over-DS,
    /// bit 1 resource-request protocol).
    pub ft_capability: u8,
}

impl Mdie {
    /// FT over the distribution system is allowed.
    pub const fn ft_over_ds(&self) -> bool {
        self.ft_capability & 1 != 0
    }

    /// Encode as an element (ID, length, body; MDID little-endian).
    pub fn encode(&self) -> [u8; 5] {
        let mdid = self.mdid.to_le_bytes();
        [EID_MDIE, 3, mdid[0], mdid[1], self.ft_capability]
    }

    /// Decode an MDIE body.
    pub fn decode(body: &[u8]) -> Option<Mdie> {
        if body.len() != 3 {
            return None;
        }
        Some(Mdie {
            mdid: u16::from_le_bytes([body[0], body[1]]),
            ft_capability: body[2],
        })
    }
}

/// One FTIE subelement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtSubelement {
    /// Subelement ID.
    pub id: u8,
    /// Value bytes.
    pub value: Vec<u8>,
}

/// Fast BSS Transition element body (fixed part + subelements).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ftie {
    /// MIC control field.
    pub mic_control: u16,
    /// Message integrity code (16 bytes).
    pub mic: [u8; 16],
    /// Authenticator nonce (32 bytes).
    pub anonce: [u8; 32],
    /// Supplicant nonce (32 bytes).
    pub snonce: [u8; 32],
    /// Subelements (R0KH-ID, R1KH-ID, GTK, IGTK, ...).
    pub subelements: Vec<FtSubelement>,
}

/// Fixed FTIE body length before subelements.
pub const FTIE_FIXED_LEN: usize = 2 + 16 + 32 + 32;

impl Ftie {
    /// Encode the body (no element ID/length prefix).
    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FTIE_FIXED_LEN + 16);
        out.extend_from_slice(&self.mic_control.to_le_bytes());
        out.extend_from_slice(&self.mic);
        out.extend_from_slice(&self.anonce);
        out.extend_from_slice(&self.snonce);
        for sub in &self.subelements {
            out.push(sub.id);
            out.push(u8::try_from(sub.value.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(&sub.value);
        }
        out
    }

    /// Decode an FTIE body. A truncated fixed part or subelement
    /// refuses the whole element.
    pub fn decode_body(body: &[u8]) -> Option<Ftie> {
        if body.len() < FTIE_FIXED_LEN {
            return None;
        }
        let mut mic = [0u8; 16];
        mic.copy_from_slice(&body[2..18]);
        let mut anonce = [0u8; 32];
        anonce.copy_from_slice(&body[18..50]);
        let mut snonce = [0u8; 32];
        snonce.copy_from_slice(&body[50..82]);
        let mut subelements = Vec::new();
        let mut i = FTIE_FIXED_LEN;
        while i < body.len() {
            if i + 2 > body.len() {
                return None;
            }
            let id = body[i];
            let len = usize::from(body[i + 1]);
            i += 2;
            if i + len > body.len() {
                return None;
            }
            subelements.push(FtSubelement {
                id,
                value: body[i..i + len].to_vec(),
            });
            i += len;
        }
        Some(Ftie {
            mic_control: u16::from_le_bytes([body[0], body[1]]),
            mic,
            anonce,
            snonce,
            subelements,
        })
    }

    /// Find a subelement by ID.
    pub fn subelement(&self, id: u8) -> Option<&[u8]> {
        self.subelements
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.value.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn mdie_codec() {
        let mdie = Mdie {
            mdid: 0x1234,
            ft_capability: 0x01,
        };
        assert!(mdie.ft_over_ds());
        assert_eq!(mdie.encode(), [54, 3, 0x34, 0x12, 0x01]);
        assert_eq!(Mdie::decode(&[0x34, 0x12, 0x01]), Some(mdie));
        assert_eq!(Mdie::decode(&[0x34, 0x12]), None);
    }

    #[test]
    fn ftie_round_trip_with_subelements() {
        let ftie = Ftie {
            mic_control: 0x0005,
            mic: [0xaa; 16],
            anonce: [0xbb; 32],
            snonce: [0xcc; 32],
            subelements: vec![
                FtSubelement {
                    id: SUB_R1KH_ID,
                    value: vec![1, 2, 3, 4, 5, 6],
                },
                FtSubelement {
                    id: SUB_R0KH_ID,
                    value: b"r0kh-name".to_vec(),
                },
            ],
        };
        let body = ftie.encode_body();
        let back = Ftie::decode_body(&body).expect("valid");
        assert_eq!(back, ftie);
        assert_eq!(back.subelement(SUB_R0KH_ID), Some(b"r0kh-name".as_slice()));
        assert_eq!(back.subelement(SUB_GTK), None);
    }

    #[test]
    fn truncated_ftie_refused() {
        assert_eq!(Ftie::decode_body(&[0u8; 40]), None);
        let mut body = vec![0u8; FTIE_FIXED_LEN];
        body.extend_from_slice(&[SUB_GTK, 10, 1, 2]);
        assert_eq!(Ftie::decode_body(&body), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_ftie() -> TestResult {
        let mdie = Mdie {
            mdid: 7,
            ft_capability: 1,
        };
        if Mdie::decode(&mdie.encode()[2..]) != Some(mdie) {
            return TestResult::Fail("MDIE codec wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/roam", smoke_ftie);
}
