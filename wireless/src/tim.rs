// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AP TIM element codec (#4069 remainder).
//!
//! AP mode is absent from ath9k/rtlwifi/rtl8xxxu/rtw88; every
//! AP implementation needs the Traffic Indication Map in its
//! beacons: DTIM count/period, bitmap control, and the partial
//! virtual bitmap of stations with buffered traffic (802.11
//! §9.4.2.5). This module encodes that bitmap from an AID set
//! with the standard offset compression (leading zero octets
//! skipped, offset in bits 7:1 of bitmap control) and answers
//! the station-side "is my AID set" check. Beaconing/MLME per
//! family remains the remainder.

use alloc::vec::Vec;

/// TIM element ID.
pub const EID_TIM: u8 = 5;
/// Largest AID (2007 per 802.11).
pub const MAX_AID: u16 = 2007;

/// A TIM element ready for a beacon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tim {
    /// Beacons until the next DTIM (0 = this is a DTIM).
    pub dtim_count: u8,
    /// DTIM period in beacons.
    pub dtim_period: u8,
    /// Bitmap control: bit 0 multicast buffered, bits 7:1 offset.
    pub bitmap_control: u8,
    /// Partial virtual bitmap octets.
    pub bitmap: Vec<u8>,
}

impl Tim {
    /// Is this beacon a DTIM?
    pub const fn is_dtim(&self) -> bool {
        self.dtim_count == 0
    }

    /// Is multicast/broadcast traffic buffered?
    pub const fn multicast_buffered(&self) -> bool {
        self.bitmap_control & 1 != 0
    }

    /// Encode as an element (ID, length, body).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.bitmap.len());
        out.push(EID_TIM);
        out.push(u8::try_from(3 + self.bitmap.len()).unwrap_or(u8::MAX));
        out.push(self.dtim_count);
        out.push(self.dtim_period);
        out.push(self.bitmap_control);
        out.extend_from_slice(&self.bitmap);
        out
    }

    /// Station-side check: is `aid` indicated in this TIM?
    pub fn aid_indicated(&self, aid: u16) -> bool {
        if aid == 0 || aid > MAX_AID {
            return false;
        }
        let offset = usize::from(self.bitmap_control >> 1) * 2;
        let byte_index = usize::from(aid / 8);
        if byte_index < offset {
            return false;
        }
        match self.bitmap.get(byte_index - offset) {
            Some(byte) => byte & (1 << (aid % 8)) != 0,
            None => false,
        }
    }
}

/// Build a TIM from the set of AIDs with buffered traffic.
/// AIDs outside 1..=MAX_AID are ignored (they cannot be
/// associated stations). The bitmap is offset-compressed and
/// trailing zero octets are trimmed, with at least one octet
/// kept as the standard requires.
pub fn build_tim(dtim_count: u8, dtim_period: u8, multicast: bool, aids: &[u16]) -> Tim {
    let mut full = [0u8; 251]; // ceil(2008 / 8)
    for aid in aids {
        if (1..=MAX_AID).contains(aid) {
            full[usize::from(aid / 8)] |= 1 << (aid % 8);
        }
    }
    let first = full.iter().position(|b| *b != 0).unwrap_or(0);
    let last = full.iter().rposition(|b| *b != 0).unwrap_or(0);
    // Offset is in units of 2 octets and must be even-aligned.
    let offset = first & !1;
    let bitmap = full[offset..=last].to_vec();
    let bitmap_control = (u8::try_from(offset / 2).unwrap_or(0) << 1) | u8::from(multicast);
    Tim {
        dtim_count,
        dtim_period,
        bitmap_control,
        bitmap,
    }
}

/// AP station/AID table feeding the TIM (#4069 wiring): AID
/// allocation (lowest free, 1..=MAX_AID), per-station buffered
/// flags, multicast buffering and DTIM countdown, so an AP
/// family beacons a correct TIM without re-deriving the
/// bookkeeping. The driver owns beacon TX and PS-Poll/U-APSD
/// delivery; this owns who is buffered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApStationTable {
    stations: Vec<([u8; 6], u16, bool)>,
    dtim_period: u8,
    dtim_count: u8,
    multicast_buffered: bool,
}

impl ApStationTable {
    /// Table with a DTIM every `dtim_period` beacons (0 = 1).
    pub fn new(dtim_period: u8) -> Self {
        let dtim_period = dtim_period.max(1);
        Self {
            stations: Vec::new(),
            dtim_period,
            dtim_count: 0,
            multicast_buffered: false,
        }
    }

    /// Associate a station: returns its AID (existing stations
    /// keep theirs; `None` when the AID space is exhausted).
    pub fn add_station(&mut self, mac: [u8; 6]) -> Option<u16> {
        if let Some((_, aid, _)) = self.stations.iter().find(|(m, _, _)| *m == mac) {
            return Some(*aid);
        }
        let aid = (1..=MAX_AID).find(|aid| !self.stations.iter().any(|(_, a, _)| a == aid))?;
        self.stations.push((mac, aid, false));
        Some(aid)
    }

    /// Disassociate: frees the AID and its buffered flag.
    pub fn remove_station(&mut self, mac: [u8; 6]) -> bool {
        let before = self.stations.len();
        self.stations.retain(|(m, _, _)| *m != mac);
        self.stations.len() != before
    }

    /// A station's AID, if associated.
    pub fn aid_of(&self, mac: [u8; 6]) -> Option<u16> {
        self.stations
            .iter()
            .find(|(m, _, _)| *m == mac)
            .map(|(_, aid, _)| *aid)
    }

    /// Mark buffered unicast for a station (PS delivery pending).
    pub fn set_buffered(&mut self, mac: [u8; 6], buffered: bool) -> bool {
        match self.stations.iter_mut().find(|(m, _, _)| *m == mac) {
            Some((_, _, flag)) => {
                *flag = buffered;
                true
            }
            None => false,
        }
    }

    /// Mark buffered multicast/broadcast (delivered at DTIM).
    pub fn set_multicast_buffered(&mut self, buffered: bool) {
        self.multicast_buffered = buffered;
    }

    /// Associated station count.
    pub fn station_count(&self) -> usize {
        self.stations.len()
    }

    /// The TIM for the next beacon, advancing the DTIM
    /// countdown. Multicast is indicated only on DTIM beacons,
    /// when it is about to be delivered.
    pub fn next_tim(&mut self) -> Tim {
        let aids: Vec<u16> = self
            .stations
            .iter()
            .filter(|(_, _, buffered)| *buffered)
            .map(|(_, aid, _)| *aid)
            .collect();
        let tim = build_tim(
            self.dtim_count,
            self.dtim_period,
            self.multicast_buffered && self.dtim_count == 0,
            &aids,
        );
        self.dtim_count = if self.dtim_count == 0 {
            self.dtim_period - 1
        } else {
            self.dtim_count - 1
        };
        tim
    }
}

#[cfg(test)]
mod ap_station_table_tests {
    use super::*;

    #[test]
    fn aid_allocation_and_tim() {
        let mut table = ApStationTable::new(3);
        assert_eq!(table.add_station([1; 6]), Some(1));
        assert_eq!(table.add_station([2; 6]), Some(2));
        assert_eq!(table.add_station([1; 6]), Some(1));
        assert!(table.set_buffered([2; 6], true));
        assert!(!table.set_buffered([9; 6], true));
        table.set_multicast_buffered(true);
        let tim = table.next_tim();
        assert!(tim.is_dtim() && tim.multicast_buffered());
        assert!(tim.aid_indicated(2) && !tim.aid_indicated(1));
        let tim = table.next_tim();
        assert_eq!(tim.dtim_count, 2);
        assert!(!tim.multicast_buffered());
        assert!(table.remove_station([1; 6]));
        assert_eq!(table.add_station([3; 6]), Some(1), "AID reused");
        assert_eq!(table.station_count(), 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_aid_set() {
        let tim = build_tim(0, 3, true, &[1, 5, 9]);
        assert!(tim.is_dtim());
        assert!(tim.multicast_buffered());
        assert!(tim.aid_indicated(1));
        assert!(tim.aid_indicated(5));
        assert!(tim.aid_indicated(9));
        assert!(!tim.aid_indicated(2));
        assert!(!tim.aid_indicated(0));
        let enc = tim.encode();
        assert_eq!(enc[0], EID_TIM);
        assert_eq!(usize::from(enc[1]), enc.len() - 2);
    }

    #[test]
    fn offset_compression() {
        // Only AID 1000 buffered: bitmap starts near octet 124.
        let tim = build_tim(2, 3, false, &[1000]);
        assert!(!tim.is_dtim());
        assert!(tim.bitmap.len() <= 3, "compressed: {:?}", tim.bitmap);
        assert!(tim.aid_indicated(1000));
        assert!(!tim.aid_indicated(999));
        assert!(!tim.aid_indicated(8));
    }

    #[test]
    fn empty_and_invalid_aids() {
        let tim = build_tim(1, 1, false, &[]);
        assert_eq!(tim.bitmap, [0]);
        assert!(!tim.aid_indicated(1));
        let tim = build_tim(1, 1, false, &[0, 5000]);
        assert!(!tim.aid_indicated(1));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_tim() -> TestResult {
        let tim = build_tim(0, 2, false, &[3, 40]);
        if !tim.aid_indicated(40) || tim.aid_indicated(41) {
            return TestResult::Fail("TIM bitmap wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/ap", smoke_tim);
}
