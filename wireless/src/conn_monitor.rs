// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! mac80211's software connection monitor (`net/mac80211/mlme.c`) for a
//! station whose driver sets `REPORTS_TX_ACK_STATUS` and leaves both
//! `CONNECTION_MONITOR` and `IEEE80211_VIF_BEACON_FILTER` clear.
//!
//! Missed beacons alone never end a connection. After `beacon_loss_count`
//! of them, or after `IEEE80211_CONNECTION_IDLE_TIME` without a frame or an
//! ACK from the access point, the station asks with a Null frame
//! (`ieee80211_mgd_probe_ap_send`). An ACK or a beacon keeps the
//! connection. It ends when `max_nullfunc_tries` Null frames got no ACK, or
//! when one has no TX status after `probe_wait_ms`.
//!
//! All times are milliseconds of one monotonic clock.
use alloc::vec::Vec;

/// `beacon_loss_count`.
const BEACON_LOSS_COUNT: u64 = 7;
/// `max_nullfunc_tries`.
const MAX_NULLFUNC_TRIES: u8 = 2;
/// `probe_wait_ms`.
const PROBE_WAIT_MS: u64 = 500;
/// `IEEE80211_CONNECTION_IDLE_TIME`.
const CONNECTION_IDLE_MS: u64 = 30_000;
/// Service steps that empty a full receive ring, with some to spare.
const STATUS_STEPS: u8 = 16;
/// `WLAN_REASON_DISASSOC_DUE_TO_INACTIVITY`: what `ieee80211_sta_work`
/// reports for [`Action::Lost`].
pub const REASON_INACTIVITY: u16 = 4;

/// What the driver does now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Idle,
    /// Hand a Null frame to the hardware, then call
    /// [`ConnectionMonitor::sent`]. Repeated until that call.
    Probe,
    /// `ieee80211_sta_connection_lost`: disconnect with
    /// [`REASON_INACTIVITY`], without a frame to the access point.
    Lost,
}

/// `IEEE80211_STA_CONNECTION_POLL` with `probe_send_count`,
/// `nullfunc_failed` and `probe_timeout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Poll {
    /// A Null frame has to go out after this many earlier ones.
    Due(u8),
    /// The latest Null frame has no TX status yet. `steps` more steps may
    /// find that it is late.
    Waiting { tries: u8, until: u64, steps: u8 },
    /// The latest Null frame got no ACK.
    Unanswered(u8),
    /// The access point acknowledged a frame.
    Answered,
}

/// The monitor of one association.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionMonitor {
    /// `ifmgd->beacon_timeout`.
    beacon_timeout_ms: u64,
    /// `bcn_mon_timer`.
    beacon_at: Option<u64>,
    /// `conn_mon_timer`.
    idle_at: Option<u64>,
    /// The later of the station's `last_rx` and `last_ack`.
    active_ms: u64,
    poll: Option<Poll>,
    /// `ieee80211_cqm_beacon_loss_notify` is owed.
    beacon_loss: bool,
}

/// `round_jiffies_up`: the next whole second.
fn round_up(at: u64) -> u64 {
    (at - at % 1000).saturating_add(1000)
}

impl ConnectionMonitor {
    /// `ieee80211_link_set_associated` and the end of
    /// `ieee80211_assoc_success`: both timers start. `beacon_interval` is in
    /// time units and never zero for an associated access point.
    pub fn new(beacon_interval: u16, now: u64) -> Self {
        let mut monitor = Self {
            beacon_timeout_ms: (BEACON_LOSS_COUNT * u64::from(beacon_interval.max(1)) * 1024)
                .div_ceil(1000),
            beacon_at: None,
            idle_at: None,
            active_ms: now,
            poll: None,
            beacon_loss: false,
        };
        monitor.restart(now);
        monitor
    }

    /// A frame off the air, after the duplicate check and before anything in
    /// it is trusted, as mac80211 sees it. `six_ghz` tells the band of the
    /// link. Returns whether it was a beacon of the access point.
    pub fn frame(
        &mut self,
        frame: &[u8],
        own: [u8; 6],
        ap: [u8; 6],
        six_ghz: bool,
        now: u64,
    ) -> bool {
        if frame.len() < 24 || frame[10..16] != ap {
            return false;
        }
        let bss = frame[16..22] == ap;
        if frame[0] == 0x80 && bss {
            self.beacon(now);
            return true;
        }
        let mine = frame[4..10] == own;
        if mine {
            self.received(now);
        }
        // An access point on 6 GHz answers a probe request to the broadcast
        // address, and `ieee80211_rx_mgmt_probe_resp` takes that there.
        if frame[0] == 0x50 && bss && (mine || six_ghz && frame[4..10] == [0xff; 6]) {
            self.probe_response(now);
        }
        false
    }

    /// `ieee80211_sta_reset_beacon_monitor` and
    /// `ieee80211_sta_reset_conn_monitor`, as after a channel switch: a poll
    /// under way ends as answered.
    pub fn restart(&mut self, now: u64) {
        self.poll = None;
        self.beacon_at = Some(round_up(now.saturating_add(self.beacon_timeout_ms)));
        self.idle_at = Some(round_up(now.saturating_add(CONNECTION_IDLE_MS)));
    }

    /// The radio slept and the firmware may have kept beacons to itself, so
    /// none of them counts as missed: they are watched from now on. The idle
    /// time goes on. With `CONNECTION_MONITOR` mac80211 leaves the beacons to
    /// the firmware altogether.
    pub fn beacons_unheard(&mut self, now: u64) {
        if self.poll.is_none() {
            self.beacon_at = Some(round_up(now.saturating_add(self.beacon_timeout_ms)));
        }
    }

    /// A beacon of the access point (`ieee80211_rx_mgmt_beacon`).
    fn beacon(&mut self, now: u64) {
        if self.poll.is_some() {
            self.restart(now);
        } else {
            self.beacon_at = Some(round_up(now.saturating_add(self.beacon_timeout_ms)));
        }
    }

    /// A probe response of the access point to this station
    /// (`ieee80211_rx_mgmt_probe_resp`): it ends a poll, but does not stand
    /// for a beacon.
    fn probe_response(&mut self, now: u64) {
        if self.poll.is_some() {
            self.restart(now);
        }
    }

    /// Any frame of the access point to this station's own address
    /// (`ieee80211_rx_h_sta_process`).
    fn received(&mut self, now: u64) {
        self.active_ms = self.active_ms.max(now);
    }

    /// The hardware's TX status of a frame to the access point
    /// (`ieee80211_tx_status_ext`, `ieee80211_sta_tx_notify`). `null` tells
    /// that it was the Null frame of [`Action::Probe`]. An ACK for any other
    /// frame ends the poll as well.
    pub fn status(&mut self, null: bool, acknowledged: bool, now: u64) {
        if acknowledged {
            self.active_ms = self.active_ms.max(now);
            if self.poll.is_some() {
                self.poll = Some(Poll::Answered);
            }
        } else if null {
            if let Some(Poll::Waiting { tries, .. }) = self.poll {
                self.poll = Some(Poll::Unanswered(tries));
            }
        }
    }

    /// The Null frame of [`Action::Probe`] is with the hardware.
    pub fn sent(&mut self, now: u64) {
        if let Some(Poll::Due(tries)) = self.poll {
            self.poll = Some(Poll::Waiting {
                tries: tries.saturating_add(1),
                until: now.saturating_add(PROBE_WAIT_MS),
                steps: STATUS_STEPS,
            });
        }
    }

    /// For a driver that stopped with frames left in its receive ring, where
    /// the TX status may lie behind them. True while [`Self::run`] would give
    /// the connection up for a status that is only late: skip it in this step.
    /// Other traffic cannot hold it off for longer than a full ring lasts.
    pub fn status_may_be_unread(&mut self, now: u64) -> bool {
        match &mut self.poll {
            Some(Poll::Waiting { until, steps, .. }) if now >= *until && *steps > 0 => {
                *steps -= 1;
                true
            }
            _ => false,
        }
    }

    /// `ieee80211_sta_bcn_mon_timer`, `ieee80211_sta_conn_mon_timer` and the
    /// connection poll of `ieee80211_sta_work`.
    pub fn run(&mut self, now: u64) -> Action {
        if self.beacon_at.is_some_and(|at| now >= at) {
            // `ieee80211_mgd_probe_ap(sdata, true)`.
            self.beacon_at = None;
            self.beacon_loss = true;
            self.poll.get_or_insert(Poll::Due(0));
        }
        if self.idle_at.is_some_and(|at| now >= at) {
            let latest = self.active_ms.saturating_add(CONNECTION_IDLE_MS);
            if latest > now {
                self.idle_at = Some(round_up(latest));
            } else {
                // `ieee80211_mgd_probe_ap(sdata, false)`.
                self.idle_at = None;
                self.poll.get_or_insert(Poll::Due(0));
            }
        }
        match self.poll {
            None => Action::Idle,
            Some(Poll::Due(_)) => Action::Probe,
            Some(Poll::Waiting { until, .. }) if until > now => Action::Idle,
            Some(Poll::Unanswered(tries)) if tries < MAX_NULLFUNC_TRIES => {
                self.poll = Some(Poll::Due(tries));
                Action::Probe
            }
            Some(Poll::Waiting { .. } | Poll::Unanswered(_)) => Action::Lost,
            Some(Poll::Answered) => {
                // `ieee80211_reset_ap_probe`.
                self.restart(now);
                Action::Idle
            }
        }
    }

    /// The access point is being polled: `ieee80211_powersave_allowed` keeps
    /// the station awake.
    pub fn polling(&self) -> bool {
        self.poll.is_some()
    }

    /// The Null frame of a poll waits for its turn on the hardware.
    pub fn probe_due(&self) -> bool {
        matches!(self.poll, Some(Poll::Due(_) | Poll::Unanswered(_)))
    }

    /// [`Self::run`] has work now.
    pub fn due(&self, now: u64) -> bool {
        self.beacon_at.is_some_and(|at| now >= at) || self.due_unheard(now)
    }

    /// [`Self::due`] while missed beacons do not count
    /// ([`Self::beacons_unheard`]).
    pub fn due_unheard(&self, now: u64) -> bool {
        self.poll.is_some() || self.idle_at.is_some_and(|at| now >= at)
    }

    /// Whether `ieee80211_cqm_beacon_loss_notify` is owed since the last call.
    pub fn take_beacon_loss(&mut self) -> bool {
        core::mem::take(&mut self.beacon_loss)
    }
}

/// `ieee80211_nullfunc_get` without power management: a QoS Null frame of
/// TID 7 to a WMM access point, a Null frame otherwise. mac80211 leaves the
/// sequence number of a QoS Null frame at zero; the driver numbers the other.
pub fn null_frame(own: [u8; 6], ap: [u8; 6], qos: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(26);
    frame.extend_from_slice(&[if qos { 0xc8 } else { 0x48 }, 1, 0, 0]);
    frame.extend_from_slice(&ap);
    frame.extend_from_slice(&own);
    frame.extend_from_slice(&ap);
    frame.extend_from_slice(&[0, 0]);
    if qos {
        frame.extend_from_slice(&[7, 0]);
    }
    frame
}

/// `Some(qos)` when `frame` has the form that [`null_frame`] builds, with
/// any sequence number. A transmit path admits only this form.
pub fn null_frame_qos(frame: &[u8]) -> Option<bool> {
    let qos = match (*frame.first()?, frame.len()) {
        (0x48, 24) => false,
        (0xc8, 26) => true,
        _ => return None,
    };
    (frame[1..4] == [1, 0, 0]
        && frame[4..10] != [0; 6]
        && frame[4] & 1 == 0
        && frame[4..10] == frame[16..22]
        && frame[22] & 15 == 0
        && (!qos || frame[24..26] == [7, 0]))
    .then_some(qos)
}

#[cfg(feature = "kernel-test")]
#[path = "conn_monitor_tests.rs"]
mod tests;
