// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wifi mode admission for the families missing AP/P2P/roam
//! (#4068/#4069/#4070 wiring).
//!
//! The audit rule is advertise-only-with-working-datapath:
//! `WirelessModes::AP` only with start/stop AP + beacon +
//! station table + data path, `P2P` only with GO negotiation +
//! remain-on-channel + GO/client vifs, roam only with a
//! reassociation path. This module is the one admission
//! decision every family makes before advertising, so a family
//! cannot claim a mode its datapath cannot carry, and the
//! refusal names exactly which piece is missing. The engines
//! behind the modes are shared: `roam::RoamSession` (802.11k/v
//! and FT admission), `tim::ApStationTable` (AP AID/TIM), and
//! `p2p_ie::GoNegotiation` (GO/client decision).

use crate::iface::WirelessModes;

/// What a family's datapath can actually carry today.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModeCaps {
    /// Station association + data path.
    pub station: bool,
    /// AP start/stop, beaconing, station add/remove, data path.
    pub ap: bool,
    /// Monitor RX (and TX where the family supports it).
    pub monitor: bool,
    /// P2P GO negotiation + GO/client vifs + remain-on-channel.
    pub p2p: bool,
    /// Reassociation roam (CONNECT while connected).
    pub roam: bool,
    /// IBSS join/leave.
    pub adhoc: bool,
}

/// Modes a family may honestly advertise under `caps`.
pub fn advertised_modes(caps: &ModeCaps) -> WirelessModes {
    let mut modes = WirelessModes::empty();
    if caps.station {
        modes |= WirelessModes::STATION;
    }
    if caps.ap {
        modes |= WirelessModes::AP;
    }
    if caps.monitor {
        modes |= WirelessModes::MONITOR;
    }
    // P2P is built from AP+station vifs (GO/client): never
    // advertise it on negotiation surface alone (#4070).
    if caps.p2p && caps.ap && caps.station {
        modes |= WirelessModes::P2P;
    }
    if caps.adhoc {
        modes |= WirelessModes::ADHOC;
    }
    modes
}

/// Why a requested mode was refused: the missing datapath
/// piece, named for the issue remainder instead of a bare
/// -EOPNOTSUPP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeRefusal {
    /// No station datapath.
    StationDatapath,
    /// No AP datapath (beacon/station table/data).
    ApDatapath,
    /// No monitor datapath.
    MonitorDatapath,
    /// P2P needs GO negotiation on AP+station vifs: refused
    /// when either vif or the negotiation surface is missing.
    P2pDatapath,
    /// No reassociation path: CONNECT-while-connected must
    /// refuse -EALREADY, as cfg80211 does without roam.
    RoamDatapath,
    /// No IBSS datapath.
    AdhocDatapath,
}

/// Admit one requested mode under `caps`. P2P additionally
/// requires the AP and station vifs it is built from (Linux
/// GO is an AP vif, client is a station vif), so a family
/// cannot advertise P2P before AP (#4069 before #4070 for
/// ath9k/rtlwifi/rtl8xxxu/rtw88; rtw89 already has both vifs).
pub fn admit_mode(caps: &ModeCaps, mode: WirelessModes) -> Result<(), ModeRefusal> {
    if mode.contains(WirelessModes::STATION) && !caps.station {
        return Err(ModeRefusal::StationDatapath);
    }
    if mode.contains(WirelessModes::AP) && !caps.ap {
        return Err(ModeRefusal::ApDatapath);
    }
    if mode.contains(WirelessModes::MONITOR) && !caps.monitor {
        return Err(ModeRefusal::MonitorDatapath);
    }
    if mode.contains(WirelessModes::P2P) && !(caps.p2p && caps.ap && caps.station) {
        return Err(ModeRefusal::P2pDatapath);
    }
    if mode.contains(WirelessModes::ADHOC) && !caps.adhoc {
        return Err(ModeRefusal::AdhocDatapath);
    }
    Ok(())
}

/// Whether CONNECT-while-connected may proceed as a roam
/// under `caps`, or must refuse -EALREADY (#4068).
pub fn admit_roam(caps: &ModeCaps) -> Result<(), ModeRefusal> {
    if caps.roam && caps.station {
        Ok(())
    } else {
        Err(ModeRefusal::RoamDatapath)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertise_only_with_datapath() {
        // ath9k/rtlwifi/rtl8xxxu/rtw88 today: station+monitor.
        let caps = ModeCaps {
            station: true,
            monitor: true,
            ..ModeCaps::default()
        };
        assert_eq!(
            advertised_modes(&caps),
            WirelessModes::STATION | WirelessModes::MONITOR
        );
        assert_eq!(
            admit_mode(&caps, WirelessModes::AP),
            Err(ModeRefusal::ApDatapath)
        );
        assert_eq!(
            admit_mode(&caps, WirelessModes::P2P),
            Err(ModeRefusal::P2pDatapath)
        );
        assert_eq!(admit_roam(&caps), Err(ModeRefusal::RoamDatapath));
        // rtw89 shape: AP+station vifs present, P2P negotiation
        // is the only missing piece.
        let caps = ModeCaps {
            station: true,
            ap: true,
            monitor: true,
            ..ModeCaps::default()
        };
        assert_eq!(
            admit_mode(&caps, WirelessModes::P2P),
            Err(ModeRefusal::P2pDatapath)
        );
        let caps = ModeCaps { p2p: true, ..caps };
        assert_eq!(admit_mode(&caps, WirelessModes::P2P), Ok(()));
        assert!(advertised_modes(&caps).contains(WirelessModes::P2P));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_modes_admission() -> TestResult {
        let caps = ModeCaps {
            station: true,
            ..ModeCaps::default()
        };
        if admit_mode(&caps, WirelessModes::AP).is_ok() {
            return TestResult::Fail("AP admitted without datapath");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/modes", smoke_modes_admission);
}
