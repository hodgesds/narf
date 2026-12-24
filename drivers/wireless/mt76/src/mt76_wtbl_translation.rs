// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! mt76 WTBL header-translation decision (Refs #2937).
//!
//! Divergence 4 of the mt76 RX audit: no WTBL (wireless table)
//! header translation. Linux mt76 programs the WTBL entry per
//! station with the peer's MAC, cipher, and — critically — the
//! header-translation mode: whether the hardware converts
//! 802.11 headers to Ethernet (and strips/keeps the QoS and
//! HT-control fields) or passes raw 802.11 up. NARF never
//! programs translation, so the RX path's assumption about
//! what the DMA buffer contains is whatever the firmware
//! default happens to be, per chip.
//!
//! This module is the translation decision, pure: given the
//! station facts (cipher, QoS, mesh/AP role, monitor state)
//! it decides the WTBL header-translation mode and the exact
//! header layout the RX path must expect. The WTBL-programming
//! wiring slice writes the entry; the mode matrix lives here.

/// Header translation mode programmed into the WTBL entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HdrTranslation {
    /// No translation: raw 802.11 header delivered.
    None,
    /// Translate to Ethernet, dropping QoS/HT-control.
    Ethernet,
    /// Translate to Ethernet, preserving QoS priority in the
    /// translated header's tag field.
    EthernetKeepQos,
}

/// Station / interface facts driving the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WtblStationFacts {
    /// Interface is in monitor mode (raw frames required).
    pub monitor: bool,
    /// Station is a mesh peer (802.11 header must survive for
    /// mesh forwarding fields).
    pub mesh_peer: bool,
    /// QoS/WMM association negotiated.
    pub qos: bool,
    /// Cipher in use requires software decryption (hardware
    /// translation would strip fields the decrypt path needs).
    pub sw_cipher: bool,
    /// AP role: translation is per-station on the AP side.
    pub ap_role: bool,
    /// Chip/firmware supports header translation at all
    /// (some mt76 generations do not).
    pub hw_supports_translation: bool,
}

/// The decided WTBL programming plus RX expectations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WtblDecision {
    /// Mode to program.
    pub mode: HdrTranslation,
    /// Header bytes the RX path must skip to reach payload.
    pub header_len: usize,
    /// Whether the RX path must parse an 802.11 header itself.
    pub rx_parses_80211: bool,
    /// Whether QoS priority is available after translation.
    pub qos_available: bool,
}

/// Ethernet header length after translation.
pub const ETHERNET_HDR_LEN: usize = 14;
/// Minimum 802.11 data header (no QoS, no HT-control, 3 addr).
pub const IEEE80211_HDR_LEN: usize = 24;
/// QoS control field length.
pub const IEEE80211_QOS_LEN: usize = 2;

/// Decide WTBL header translation for one station.
///
/// Rules, mirroring Linux mt76:
/// - monitor and mesh always get raw 802.11;
/// - software-cipher stations get raw 802.11 (decrypt needs
///   the original header);
/// - hardware without translation support gets raw;
/// - otherwise Ethernet translation, keeping QoS when the
///   association negotiated it.
pub fn decide_wtbl_translation(facts: WtblStationFacts) -> WtblDecision {
    let raw = facts.monitor || facts.mesh_peer || facts.sw_cipher || !facts.hw_supports_translation;
    if raw {
        return WtblDecision {
            mode: HdrTranslation::None,
            header_len: IEEE80211_HDR_LEN + if facts.qos { IEEE80211_QOS_LEN } else { 0 },
            rx_parses_80211: true,
            qos_available: facts.qos,
        };
    }
    if facts.qos {
        WtblDecision {
            mode: HdrTranslation::EthernetKeepQos,
            header_len: ETHERNET_HDR_LEN,
            rx_parses_80211: false,
            qos_available: true,
        }
    } else {
        WtblDecision {
            mode: HdrTranslation::Ethernet,
            header_len: ETHERNET_HDR_LEN,
            rx_parses_80211: false,
            qos_available: false,
        }
    }
}

/// Whether changing `old` facts to `new` facts requires
/// reprogramming the WTBL entry (mode or header layout
/// changed). Avoids WTBL writes on every station update.
pub fn wtbl_reprogram_needed(old: WtblStationFacts, new: WtblStationFacts) -> bool {
    decide_wtbl_translation(old) != decide_wtbl_translation(new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> WtblStationFacts {
        WtblStationFacts {
            monitor: false,
            mesh_peer: false,
            qos: true,
            sw_cipher: false,
            ap_role: false,
            hw_supports_translation: true,
        }
    }

    #[test]
    fn station_qos_gets_ethernet_keep_qos() {
        let decision = decide_wtbl_translation(facts());
        assert_eq!(decision.mode, HdrTranslation::EthernetKeepQos);
        assert_eq!(decision.header_len, ETHERNET_HDR_LEN);
        assert!(!decision.rx_parses_80211);
        assert!(decision.qos_available);
    }

    #[test]
    fn station_without_qos_gets_plain_ethernet() {
        let mut f = facts();
        f.qos = false;
        let decision = decide_wtbl_translation(f);
        assert_eq!(decision.mode, HdrTranslation::Ethernet);
        assert!(!decision.qos_available);
    }

    #[test]
    fn monitor_mesh_sw_cipher_and_no_hw_stay_raw() {
        for mutate in [
            |f: &mut WtblStationFacts| f.monitor = true,
            |f: &mut WtblStationFacts| f.mesh_peer = true,
            |f: &mut WtblStationFacts| f.sw_cipher = true,
            |f: &mut WtblStationFacts| f.hw_supports_translation = false,
        ] {
            let mut f = facts();
            mutate(&mut f);
            let decision = decide_wtbl_translation(f);
            assert_eq!(decision.mode, HdrTranslation::None);
            assert!(decision.rx_parses_80211);
            assert_eq!(decision.header_len, IEEE80211_HDR_LEN + IEEE80211_QOS_LEN);
        }
    }

    #[test]
    fn raw_header_len_tracks_qos() {
        let mut f = facts();
        f.monitor = true;
        f.qos = false;
        assert_eq!(decide_wtbl_translation(f).header_len, IEEE80211_HDR_LEN);
    }

    #[test]
    fn reprogram_only_when_decision_changes() {
        let base = facts();
        assert!(!wtbl_reprogram_needed(base, base));
        let mut monitor = base;
        monitor.monitor = true;
        assert!(wtbl_reprogram_needed(base, monitor));
        // AP role alone does not change the mode.
        let mut ap = base;
        ap.ap_role = true;
        assert!(!wtbl_reprogram_needed(base, ap));
    }
}
