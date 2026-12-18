// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wi-Fi P2P information element codec (#4070 remainder).
//!
//! P2P is absent from ath9k/rtlwifi/rtl8xxxu/rtw88/rtw89; the
//! GO/client negotiation every one of them needs speaks the P2P
//! IE (Wi-Fi P2P Technical Specification: vendor element, OUI
//! 50:6f:9a, type 9, then attribute TLVs with u16-LE lengths).
//! This module encodes/decodes the attributes GO negotiation
//! uses — status, GO intent, config timeout, listen/operating
//! channel — and the GO-intent tie-break rule. Wiring P2P
//! interfaces into each family remains the remainder.

use alloc::vec::Vec;

/// P2P OUI.
pub const P2P_OUI: [u8; 3] = [0x50, 0x6f, 0x9a];
/// P2P OUI type.
pub const P2P_OUI_TYPE: u8 = 9;

/// Attribute IDs used in GO negotiation.
pub mod attr {
    /// Status.
    pub const STATUS: u8 = 0;
    /// Minor reason code.
    pub const MINOR_REASON: u8 = 1;
    /// GO intent.
    pub const GO_INTENT: u8 = 4;
    /// Configuration timeout.
    pub const CONFIG_TIMEOUT: u8 = 5;
    /// Listen channel.
    pub const LISTEN_CHANNEL: u8 = 6;
    /// Operating channel.
    pub const OPERATING_CHANNEL: u8 = 17;
}

/// One P2P attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    /// Attribute ID.
    pub id: u8,
    /// Attribute value bytes.
    pub value: Vec<u8>,
}

/// Encode attributes as a P2P IE body (OUI + type + TLVs).
pub fn encode_ie(attrs: &[Attribute]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&P2P_OUI);
    out.push(P2P_OUI_TYPE);
    for a in attrs {
        out.push(a.id);
        let len = u16::try_from(a.value.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&a.value);
    }
    out
}

/// Decode a P2P IE body. Wrong OUI/type or a truncated TLV
/// refuses the whole element.
pub fn decode_ie(body: &[u8]) -> Option<Vec<Attribute>> {
    if body.len() < 4 || body[0..3] != P2P_OUI || body[3] != P2P_OUI_TYPE {
        return None;
    }
    let mut attrs = Vec::new();
    let mut i = 4;
    while i < body.len() {
        if i + 3 > body.len() {
            return None;
        }
        let id = body[i];
        let len = usize::from(u16::from_le_bytes([body[i + 1], body[i + 2]]));
        i += 3;
        if i + len > body.len() {
            return None;
        }
        attrs.push(Attribute {
            id,
            value: body[i..i + len].to_vec(),
        });
        i += len;
    }
    Some(attrs)
}

/// GO intent attribute value: intent 0..=15 in bits 7:1, tie
/// breaker bit in bit 0.
pub fn go_intent_value(intent: u8, tie_breaker: bool) -> Option<u8> {
    if intent > 15 {
        return None;
    }
    Some((intent << 1) | u8::from(tie_breaker))
}

/// Who becomes GO: higher intent wins; equal intent is broken
/// by the tie-breaker bit (the side with 1 wins when the other
/// has 0); intent 15 means "must be GO" and two 15s fail
/// negotiation. Returns `Some(true)` if we become GO,
/// `Some(false)` if the peer does, `None` on failure.
pub fn go_decision(our: u8, peer: u8) -> Option<bool> {
    let our_intent = our >> 1;
    let peer_intent = peer >> 1;
    if our_intent == 15 && peer_intent == 15 {
        return None;
    }
    if our_intent != peer_intent {
        return Some(our_intent > peer_intent);
    }
    let our_tb = our & 1;
    let peer_tb = peer & 1;
    if our_tb == peer_tb {
        // Equal intent and equal tie breaker: negotiation fails
        // and retries with a flipped tie breaker.
        return None;
    }
    Some(our_tb > peer_tb)
}

/// Channel attribute value: country (3 bytes), operating class,
/// channel number.
pub fn channel_value(country: [u8; 3], operating_class: u8, channel: u8) -> [u8; 5] {
    [country[0], country[1], country[2], operating_class, channel]
}

/// GO negotiation session (#4070 wiring): builds the P2P IE for
/// GO Negotiation Request/Response/Confirmation and decides the
/// role from the peer's IE, including the tie-breaker flip on a
/// failed round. The driver owns remain-on-channel, action-frame
/// TX/RX and starting the GO (AP vif) or client (station vif)
/// the outcome names; no P2P mode is advertised by this alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoNegotiation {
    intent: u8,
    tie_breaker: bool,
    listen_channel: u8,
    operating_channel: u8,
}

/// Negotiation outcome for this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoOutcome {
    /// We are Group Owner: start the GO (AP) vif on
    /// `operating_channel`.
    BecomeGo {
        /// Channel the group operates on.
        operating_channel: u8,
    },
    /// Peer is Group Owner: join as P2P client (station vif).
    BecomeClient {
        /// Channel the group operates on.
        operating_channel: u8,
    },
    /// Negotiation failed (equal intent/tie-breaker or both
    /// intent 15): retry with the tie breaker flipped, which
    /// this session has already done for the next round.
    Retry,
    /// Peer IE malformed or missing GO intent: drop it.
    Ignore,
}

impl GoNegotiation {
    /// Session with GO `intent` (0..=15), initial tie breaker,
    /// listen channel and preferred operating channel.
    pub fn new(
        intent: u8,
        tie_breaker: bool,
        listen_channel: u8,
        operating_channel: u8,
    ) -> Option<Self> {
        go_intent_value(intent, tie_breaker)?;
        Some(Self {
            intent,
            tie_breaker,
            listen_channel,
            operating_channel,
        })
    }

    /// P2P IE body for a GO Negotiation frame: status success,
    /// GO intent, config timeout, listen + operating channel.
    pub fn ie(&self, country: [u8; 3], operating_class: u8) -> Vec<u8> {
        encode_ie(&[
            Attribute {
                id: attr::STATUS,
                value: alloc::vec![0],
            },
            Attribute {
                id: attr::GO_INTENT,
                value: alloc::vec![go_intent_value(self.intent, self.tie_breaker).unwrap_or(0)],
            },
            Attribute {
                id: attr::CONFIG_TIMEOUT,
                value: alloc::vec![0, 0],
            },
            Attribute {
                id: attr::LISTEN_CHANNEL,
                value: channel_value(country, operating_class, self.listen_channel).to_vec(),
            },
            Attribute {
                id: attr::OPERATING_CHANNEL,
                value: channel_value(country, operating_class, self.operating_channel).to_vec(),
            },
        ])
    }

    /// Decide from the peer's P2P IE body. The operating
    /// channel is the GO's: ours when we win, the peer's
    /// advertised one (falling back to ours) when they do.
    pub fn on_peer_ie(&mut self, body: &[u8]) -> GoOutcome {
        let Some(attrs) = decode_ie(body) else {
            return GoOutcome::Ignore;
        };
        let Some(peer_intent) = attrs
            .iter()
            .find(|a| a.id == attr::GO_INTENT)
            .and_then(|a| a.value.first().copied())
        else {
            return GoOutcome::Ignore;
        };
        if attrs
            .iter()
            .find(|a| a.id == attr::STATUS)
            .and_then(|a| a.value.first().copied())
            .is_some_and(|status| status != 0)
        {
            return GoOutcome::Retry;
        }
        let our = go_intent_value(self.intent, self.tie_breaker).unwrap_or(0);
        match go_decision(our, peer_intent) {
            Some(true) => GoOutcome::BecomeGo {
                operating_channel: self.operating_channel,
            },
            Some(false) => {
                let peer_channel = attrs
                    .iter()
                    .find(|a| a.id == attr::OPERATING_CHANNEL)
                    .and_then(|a| a.value.get(4).copied())
                    .filter(|c| *c != 0)
                    .unwrap_or(self.operating_channel);
                GoOutcome::BecomeClient {
                    operating_channel: peer_channel,
                }
            }
            None => {
                self.tie_breaker = !self.tie_breaker;
                GoOutcome::Retry
            }
        }
    }
}

#[cfg(test)]
mod go_negotiation_tests {
    use super::*;

    #[test]
    fn go_client_and_retry_outcomes() {
        let mut ours = GoNegotiation::new(7, true, 1, 36).unwrap();
        let peer = GoNegotiation::new(3, false, 1, 44).unwrap();
        assert_eq!(
            ours.on_peer_ie(&peer.ie(*b"US ", 81)),
            GoOutcome::BecomeGo {
                operating_channel: 36
            }
        );
        let mut ours = GoNegotiation::new(3, false, 1, 36).unwrap();
        assert_eq!(
            ours.on_peer_ie(&peer.ie(*b"US ", 81)),
            GoOutcome::BecomeClient {
                operating_channel: 44
            }
        );
        // Equal intent + tie breaker: retry with flip, then win.
        let mut ours = GoNegotiation::new(7, false, 1, 36).unwrap();
        let peer = GoNegotiation::new(7, false, 1, 36).unwrap();
        assert_eq!(ours.on_peer_ie(&peer.ie(*b"US ", 81)), GoOutcome::Retry);
        assert_eq!(
            ours.on_peer_ie(&peer.ie(*b"US ", 81)),
            GoOutcome::BecomeGo {
                operating_channel: 36
            }
        );
        assert_eq!(ours.on_peer_ie(&[0, 1, 2]), GoOutcome::Ignore);
        assert!(GoNegotiation::new(16, false, 1, 36).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn ie_round_trip() {
        let attrs = vec![
            Attribute {
                id: attr::GO_INTENT,
                value: vec![go_intent_value(7, true).expect("intent")],
            },
            Attribute {
                id: attr::LISTEN_CHANNEL,
                value: channel_value(*b"US ", 81, 6).to_vec(),
            },
        ];
        let body = encode_ie(&attrs);
        assert_eq!(&body[0..4], &[0x50, 0x6f, 0x9a, 9]);
        assert_eq!(decode_ie(&body), Some(attrs));
    }

    #[test]
    fn malformed_ie_refused() {
        assert_eq!(decode_ie(&[0x00, 0x6f, 0x9a, 9]), None);
        assert_eq!(decode_ie(&[0x50, 0x6f, 0x9a, 9, 4, 5, 0, 1]), None);
        assert_eq!(decode_ie(&[]), None);
    }

    #[test]
    fn go_negotiation() {
        let hi = go_intent_value(10, false).expect("v");
        let lo = go_intent_value(4, true).expect("v");
        assert_eq!(go_decision(hi, lo), Some(true));
        assert_eq!(go_decision(lo, hi), Some(false));
        let a = go_intent_value(7, true).expect("v");
        let b = go_intent_value(7, false).expect("v");
        assert_eq!(go_decision(a, b), Some(true));
        assert_eq!(go_decision(a, a), None);
        let must = go_intent_value(15, false).expect("v");
        assert_eq!(go_decision(must, must), None);
        assert_eq!(go_decision(must, lo), Some(true));
        assert!(go_intent_value(16, false).is_none());
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_p2p_ie() -> TestResult {
        let attrs = [Attribute {
            id: attr::STATUS,
            value: alloc::vec![0],
        }];
        if decode_ie(&encode_ie(&attrs)).map(|a| a.len()) != Some(1) {
            return TestResult::Fail("P2P IE codec wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/p2p", smoke_p2p_ie);
}
