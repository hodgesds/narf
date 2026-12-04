// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Associated station beacon monitoring (Linux mt7921/mt7925 mcu.c).
use super::{scan::scan_id, station::Command, Backend, Error, ScanBss, Session};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Timing {
    pub interval: u16,
    pub dtim: u8,
}

impl Timing {
    /// ieee80211_get_dtim and ieee80211_assoc_success. A nontransmitted
    /// BSSID's index overrides the transmitted BSSID's TIM period.
    pub fn from_ies(interval: u16, ies: &[u8]) -> Self {
        let find = |id| narf_wireless::mlme::iter_ies(ies).find(|ie| ie.id == id);
        let period = find(85)
            .filter(|ie| ie.body.len() >= 3)
            .or_else(|| find(5).filter(|ie| ie.body.len() >= 2))
            .map_or(1, |ie| ie.body[1].max(1));
        Self {
            interval,
            dtim: period,
        }
    }

    fn bcnft(self, bss: u8, modern: bool) -> ([u8; 16], usize) {
        let mut body = [0; 16];
        let len = if modern { 12 } else { 8 };
        body[0] = bss;
        body[4..6].copy_from_slice(&22u16.to_le_bytes());
        body[6..8].copy_from_slice(&(len as u16).to_le_bytes());
        body[8..10].copy_from_slice(&self.interval.to_le_bytes());
        body[10] = self.dtim;
        (body, 4 + len)
    }
}

/// Keep beacon timing separately from the probe-response IEs cfg80211 reports.
#[derive(Clone, Debug, Default)]
pub(super) struct Timings(Vec<([u8; 6], u8, Timing)>);

use alloc::vec::Vec;
impl Timings {
    pub fn record(&mut self, bss: &ScanBss) {
        if let Some(id) = scan_id(bss) {
            self.insert((
                bss.bssid,
                id,
                Timing::from_ies(bss.beacon_interval, &bss.information_elements),
            ));
        }
    }
    fn insert(&mut self, row: ([u8; 6], u8, Timing)) {
        self.0.retain(|r| (r.0, r.1) != (row.0, row.1));
        if self.0.len() == 64 {
            self.0.remove(0);
        }
        self.0.push(row);
    }
    pub fn merge(&mut self, scan: &Self) {
        for &row in &scan.0 {
            self.insert(row);
        }
    }
    pub fn for_bss(&self, bss: &ScanBss) -> Timing {
        self.0
            .iter()
            .find(|r| r.0 == bss.bssid && Some(r.1) == scan_id(bss))
            .map_or_else(
                || Timing::from_ies(bss.beacon_interval, &bss.information_elements),
                |r| r.2,
            )
    }
}

#[derive(Debug, Default)]
pub(super) struct Monitor {
    armed: u8,
    lost: u8,
}

impl Monitor {
    pub fn set(&mut self, bss: u8, enabled: bool) {
        let bit = 1u8 << bss;
        self.lost &= !bit;
        if enabled {
            self.armed |= bit;
        } else {
            self.armed &= !bit;
        }
    }
    pub fn enabled(&self, bss: u8) -> bool {
        self.armed & (1 << bss) != 0
    }
    pub fn take_loss(&mut self, bss: u8) -> bool {
        let bit = 1 << bss;
        let lost = self.lost & bit != 0;
        self.lost &= !bit;
        lost
    }
    /// Hardware calls this at dequeue, before command waiters or the event
    /// mailbox. Only a currently monitored BSS can acquire a loss indication.
    ///
    /// `mt7925_mcu_connection_loss_iter` / `mt7921_mcu_connection_loss_iter`
    /// read only the header's `bss_idx`: a station vif with that index and
    /// beacon filtering gets `ieee80211_connection_loss`, whatever the
    /// reason TLV holds. A short or odd trailing TLV is therefore still a
    /// loss; only its reason goes unreported. Every event is logged: the
    /// link ends on it, and a consumed one must not vanish.
    pub fn event(&mut self, modern: bool, frame: &[u8]) -> bool {
        if frame.get(28) != Some(&(if modern { 0x0c } else { 0x13 }))
            || frame.get(30).is_none_or(|o| (o & 4 != 0) != modern)
        {
            return false;
        }
        let body = frame.get(36..).unwrap_or(&[]);
        let Some(&bss) = body.first() else {
            note_beacon_loss(None, None, false, body.len());
            return true;
        };
        // UNI `mt7925_uni_beacon_loss_event`: `{ bss_idx, pad[3] }` then
        // `{ tag, len, reason, nr_btolink, pad[2] }`;
        // CONNAC2 `mt76_connac_beacon_loss_event`: `{ bss_idx, reason }`.
        let reason = if modern {
            body.get(6..9).and_then(|tlv| {
                let len = usize::from(u16::from_le_bytes([tlv[0], tlv[1]]));
                (len >= 5 && body.len() >= 4 + len).then_some(tlv[2])
            })
        } else {
            body.get(1).copied()
        };
        let lost = bss < 8 && self.enabled(bss);
        if lost {
            self.lost |= 1 << bss;
        }
        note_beacon_loss(Some(bss), reason, lost, body.len());
        true
    }
}

/// `mt76: firmware beacon loss ...`: the firmware's BSS_BEACON_LOSS event,
/// whether it ends a monitored link (`ieee80211_connection_loss`) or is
/// dropped (no such monitored BSS, or no header at all).
#[cold]
#[inline(never)]
fn note_beacon_loss(bss: Option<u8>, reason: Option<u8>, lost: bool, len: usize) {
    use core::fmt::Write;
    let what = if lost {
        "ends the monitored link"
    } else {
        "ignored: no monitored BSS"
    };
    let _ = match (bss, reason) {
        (Some(bss), Some(reason)) => writeln!(
            crate::platform::Console,
            "mt76: firmware beacon loss bss={bss} reason={reason} ({what})"
        ),
        (Some(bss), None) => writeln!(
            crate::platform::Console,
            "mt76: firmware beacon loss bss={bss} reason=? ({len}-byte body; {what})"
        ),
        (None, _) => writeln!(
            crate::platform::Console,
            "mt76: firmware beacon loss event without a BSS index ({len}-byte body); ignored"
        ),
    };
}

impl<B: Backend> Session<B> {
    pub(super) async fn program_beacon_timing(&mut self, timing: Timing) -> Result<(), Error> {
        let (body, len) = timing.bcnft(self.station.link.bss(), self.firmware.connac3);
        self.exchange(Command::Unified { id: 2 }, &body[..len])
            .await?;
        self.station.beacon_timing = Some(timing);
        if crate::mt7921::debug::enabled() {
            use core::fmt::Write;
            let _ = writeln!(
                crate::platform::PriorityConsole::<7>,
                "mt76: station beacon timing bss={} interval={} TU dtim={}",
                self.station.link.bss(),
                timing.interval,
                timing.dtim
            );
        }
        Ok(())
    }

    /// Part of the association's publication: like every other join
    /// command, each earns fresh station TX authority after its wait, so a
    /// policy lost while one is in flight publishes nothing further.
    pub(super) async fn start_beacon_monitor(&mut self, timing: Timing) -> Result<(), Error> {
        let bss = self.station.link.bss();
        self.check_station_tx()?;
        self.program_beacon_timing(timing).await?;
        self.check_station_tx()?;
        self.backend.beacon_monitor().set(bss, true);
        self.set_other_beacon_filter(true).await?;
        self.check_station_tx()
    }
    pub(super) async fn stop_beacon_monitor(&mut self) -> Result<(), Error> {
        let bss = self.station.link.bss();
        if !self.backend.beacon_monitor().enabled(bss) {
            return Ok(());
        }
        self.backend.beacon_monitor().set(bss, false);
        self.station.next_beacon_timing = None;
        self.station.beacon_timing = None;
        if self.firmware.connac3 {
            self.exchange(Command::Unified { id: 2 }, &[bss, 0, 0, 0, 27, 0, 4, 0])
                .await?;
        } else {
            self.notify(
                Command::Ce {
                    id: 0x17,
                    query: false,
                },
                &[bss, 0, 0, 0],
            )
            .await?;
        }
        // DROP_OTHER_BEACON is PHY-wide. Keep it for the other station BSS.
        self.set_other_beacon_filter(self.other_station_permission().is_some())
            .await
    }
}
