// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Beacons every 100 time units: seven of them take 717 ms, and the timer
/// rounds up to the next whole second.
const INTERVAL: u16 = 100;

/// The next time at which the monitor does something, searched in 1 ms steps.
fn next(monitor: &mut ConnectionMonitor, from: u64, to: u64) -> Option<(u64, Action)> {
    (from..=to).find_map(|now| match monitor.run(now) {
        Action::Idle => None,
        action => Some((now, action)),
    })
}

/// `ieee80211_sta_bcn_mon_timer`: seven missed beacons start a poll, and an
/// ACK for its Null frame keeps the connection until the next seven.
fn smoke_conn_monitor_polls_after_missed_beacons_and_an_ack_keeps_the_link() -> TestResult {
    let mut monitor = ConnectionMonitor::new(INTERVAL, 100);
    for beacon in 1..50 {
        let now = 100 + beacon * 102;
        if monitor.run(now) != Action::Idle {
            return TestResult::Fail("polled although beacons came");
        }
        monitor.beacon(now);
    }
    if monitor.take_beacon_loss() {
        return TestResult::Fail("reported a beacon loss although beacons came");
    }
    // The last beacon came at 5098 ms: 5098 + 717, rounded up.
    if next(&mut monitor, 5098, 9000) != Some((6000, Action::Probe)) || !monitor.polling() {
        return TestResult::Fail("no poll after seven missed beacons");
    }
    if !monitor.take_beacon_loss() || monitor.take_beacon_loss() {
        return TestResult::Fail("beacon loss not reported exactly once");
    }
    // Until the frame is with the hardware the monitor goes on asking.
    if monitor.run(6700) != Action::Probe || !monitor.probe_due() {
        return TestResult::Fail("a Null frame that never left started its wait");
    }
    monitor.sent(6700);
    if monitor.run(6700) != Action::Idle || monitor.probe_due() {
        return TestResult::Fail("a second Null frame before the first one's status");
    }
    monitor.status(true, true, 6710);
    if monitor.run(6710) != Action::Idle || monitor.polling() {
        return TestResult::Fail("an acknowledged Null frame did not end the poll");
    }
    if next(&mut monitor, 6711, 20_000) != Some((8000, Action::Probe)) {
        return TestResult::Fail("beacons were not watched again after the poll");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/conn_monitor",
    smoke_conn_monitor_polls_after_missed_beacons_and_an_ack_keeps_the_link
);

/// `ieee80211_sta_work`: two Null frames without an ACK, or one without a TX
/// status for 500 ms, end the connection.
fn smoke_conn_monitor_loses_the_link_after_two_unanswered_null_frames() -> TestResult {
    let mut monitor = ConnectionMonitor::new(INTERVAL, 0);
    if next(&mut monitor, 0, 5000) != Some((1000, Action::Probe)) {
        return TestResult::Fail("first Null frame");
    }
    monitor.sent(1000);
    monitor.status(true, false, 1005);
    if monitor.run(1005) != Action::Probe {
        return TestResult::Fail("one lost Null frame ended the link or was not repeated");
    }
    monitor.sent(1005);
    monitor.status(true, false, 1010);
    if monitor.run(1010) != Action::Lost {
        return TestResult::Fail("two lost Null frames kept the link");
    }

    let mut silent = ConnectionMonitor::new(INTERVAL, 0);
    if silent.run(1000) != Action::Probe {
        return TestResult::Fail("Null frame of the silent case");
    }
    silent.sent(1000);
    if silent.run(1499) != Action::Idle || silent.run(1500) != Action::Lost {
        return TestResult::Fail("a Null frame without a TX status has 500 ms");
    }

    // Held up for a second, the driver left frames in the ring and the TX
    // status behind them. It reads on, but only for as long as a ring lasts.
    for answered in [false, true] {
        let mut late = ConnectionMonitor::new(INTERVAL, 0);
        if late.run(1000) != Action::Probe {
            return TestResult::Fail("Null frame of the late case");
        }
        late.sent(1000);
        if late.status_may_be_unread(1499) {
            return TestResult::Fail("a status was late before its time");
        }
        let steps = (0..100)
            .take_while(|_| late.status_may_be_unread(2000))
            .count();
        if steps != usize::from(STATUS_STEPS) {
            return TestResult::Fail("a late status was waited for too short or without end");
        }
        late.status(true, answered, 2000);
        let expected = if answered {
            Action::Idle
        } else {
            Action::Probe
        };
        if late.run(2000) != expected {
            return TestResult::Fail("a late status did not count");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/conn_monitor",
    smoke_conn_monitor_loses_the_link_after_two_unanswered_null_frames
);

/// A beacon, a probe response or the ACK of any other frame ends a poll
/// (`ieee80211_reset_ap_probe`). A lost data frame says nothing.
fn smoke_conn_monitor_poll_ends_on_any_sign_of_the_access_point() -> TestResult {
    for sign in 0..3 {
        let mut monitor = ConnectionMonitor::new(INTERVAL, 0);
        if monitor.run(1000) != Action::Probe {
            return TestResult::Fail("poll start");
        }
        monitor.sent(1000);
        monitor.status(false, false, 1001);
        if monitor.run(1001) != Action::Idle || !monitor.polling() {
            return TestResult::Fail("a lost data frame counted as a lost Null frame");
        }
        match sign {
            0 => monitor.beacon(1100),
            1 => monitor.probe_response(1100),
            _ => monitor.status(false, true, 1100),
        }
        if monitor.run(1600) != Action::Idle || monitor.polling() {
            return TestResult::Fail("a sign of the access point did not end the poll");
        }
        // A status that comes late belongs to no poll.
        monitor.status(true, false, 1601);
        if monitor.run(1601) != Action::Idle {
            return TestResult::Fail("a late status started a poll");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/conn_monitor",
    smoke_conn_monitor_poll_ends_on_any_sign_of_the_access_point
);

/// `ieee80211_sta_conn_mon_timer`: beacons alone do not show that the access
/// point still knows the station. 30 s after its last frame or ACK it is
/// asked, and traffic moves that time.
fn smoke_conn_monitor_polls_an_idle_link_after_thirty_seconds() -> TestResult {
    for traffic in [false, true] {
        let mut monitor = ConnectionMonitor::new(INTERVAL, 0);
        let mut polled = None;
        for now in (0..70_000).step_by(100) {
            monitor.beacon(now);
            if traffic && now == 20_500 {
                monitor.received(now);
            }
            if monitor.run(now) == Action::Probe {
                polled = Some(now);
                break;
            }
        }
        let expected = if traffic { 51_000 } else { 31_000 };
        if polled != Some(expected) {
            return TestResult::Fail("idle poll time");
        }
        if monitor.take_beacon_loss() {
            return TestResult::Fail("an idle poll reported a beacon loss");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/conn_monitor",
    smoke_conn_monitor_polls_an_idle_link_after_thirty_seconds
);

/// Beacons that a sleeping radio did not pass on do not count as missed. The
/// idle time does not care: the access point is asked after 30 s all the same.
fn smoke_conn_monitor_unheard_beacons_are_not_missed_beacons() -> TestResult {
    let mut monitor = ConnectionMonitor::new(INTERVAL, 0);
    if !monitor.due(5000) || monitor.due_unheard(5000) {
        return TestResult::Fail("the beacon time counted for a sleeping radio");
    }
    monitor.beacons_unheard(5000);
    if monitor.run(5000) != Action::Idle || monitor.take_beacon_loss() {
        return TestResult::Fail("unheard beacons started a poll");
    }
    // Awake again, seven missed beacons are a loss as before.
    if next(&mut monitor, 5001, 9000) != Some((6000, Action::Probe)) || !monitor.take_beacon_loss()
    {
        return TestResult::Fail("beacons were not watched after the sleep");
    }
    // Sleep does not end a poll.
    monitor.beacons_unheard(6000);
    if monitor.run(6000) != Action::Probe {
        return TestResult::Fail("a sleep ended a poll");
    }
    let mut idle = ConnectionMonitor::new(INTERVAL, 0);
    idle.beacons_unheard(30_900);
    if idle.due_unheard(30_900) || !idle.due_unheard(31_000) {
        return TestResult::Fail("idle time of a sleeping radio");
    }
    if idle.run(31_000) != Action::Probe || idle.take_beacon_loss() {
        return TestResult::Fail("no idle poll after a long sleep");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/conn_monitor",
    smoke_conn_monitor_unheard_beacons_are_not_missed_beacons
);

/// Which received frames count: the access point's own beacons, and its frames
/// to this station. Other stations' traffic, group frames and foreign beacons
/// say nothing about this link.
fn smoke_conn_monitor_counts_only_frames_of_its_access_point() -> TestResult {
    let own = [2, 0, 0, 0, 0, 1];
    let ap = [2, 0, 0, 0, 0, 2];
    let other = [2, 0, 0, 0, 0, 3];
    let frame = |kind: u8, to: [u8; 6], from: [u8; 6], bss: [u8; 6]| {
        let mut bytes = [0u8; 24];
        bytes[0] = kind;
        bytes[4..10].copy_from_slice(&to);
        bytes[10..16].copy_from_slice(&from);
        bytes[16..22].copy_from_slice(&bss);
        bytes
    };
    let cases = [
        (frame(0x80, [255; 6], ap, ap), true, 0),
        (frame(0x80, [255; 6], other, other), false, 0),
        (frame(0x08, own, ap, other), false, 900),
        (frame(0x08, [255; 6], ap, other), false, 0),
        (frame(0x08, other, ap, other), false, 0),
        (frame(0x50, own, ap, ap), false, 900),
    ];
    for (bytes, beacon, active) in cases {
        let mut monitor = ConnectionMonitor::new(INTERVAL, 0);
        if monitor.frame(&bytes, own, ap, false, 900) != beacon {
            return TestResult::Fail("a frame was taken for a beacon, or a beacon was not");
        }
        // A beacon at 900 ms moves the timer from 1000 to 2000 ms.
        let moved = monitor.run(1500) == Action::Idle;
        if moved != beacon || monitor.active_ms != active {
            return TestResult::Fail("a frame was counted wrongly");
        }
        if monitor.frame(&bytes[..23], own, ap, false, 1600) || monitor.active_ms != active {
            return TestResult::Fail("a short frame was counted");
        }
    }
    // `ieee80211_rx_mgmt_probe_resp`: only on 6 GHz does a probe response to
    // the broadcast address answer a poll. It is no frame to this station.
    for (six_ghz, from) in [(false, ap), (true, other), (true, ap)] {
        let mut monitor = ConnectionMonitor::new(INTERVAL, 0);
        if monitor.run(1000) != Action::Probe {
            return TestResult::Fail("poll before a broadcast probe response");
        }
        monitor.sent(1000);
        let answer = frame(0x50, [255; 6], from, from);
        monitor.frame(&answer, own, ap, six_ghz, 1100);
        if monitor.polling() == (six_ghz && from == ap) || monitor.active_ms != 0 {
            return TestResult::Fail("broadcast probe response counted wrongly");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/conn_monitor",
    smoke_conn_monitor_counts_only_frames_of_its_access_point
);

/// `ieee80211_nullfunc_get`, and the only two forms a transmit path admits.
fn smoke_conn_monitor_null_frame_forms() -> TestResult {
    let own = [2, 0, 0, 0, 0, 1];
    let ap = [2, 0, 0, 0, 0, 2];
    let plain = null_frame(own, ap, false);
    let qos = null_frame(own, ap, true);
    if plain.len() != 24 || plain[..2] != [0x48, 1] || null_frame_qos(&plain) != Some(false) {
        return TestResult::Fail("Null frame");
    }
    if qos.len() != 26 || qos[..2] != [0xc8, 1] || null_frame_qos(&qos) != Some(true) {
        return TestResult::Fail("QoS Null frame");
    }
    if qos[4..10] != ap || qos[10..16] != own || qos[16..22] != ap || qos[24..] != [7, 0] {
        return TestResult::Fail("addresses or TID");
    }
    // From the access point, power management, a group address, a foreign
    // BSSID, a fragment number and another TID.
    for (at, value) in [(1, 2), (1, 0x11), (4, 3), (16, 6), (22, 1), (24, 0)] {
        let mut bad = qos.clone();
        bad[at] = value;
        if null_frame_qos(&bad).is_some() {
            return TestResult::Fail("a foreign Null form was admitted");
        }
    }
    if null_frame_qos(&qos[..24]).is_some() || null_frame_qos(&[]).is_some() {
        return TestResult::Fail("a short frame was admitted");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/conn_monitor", smoke_conn_monitor_null_frame_forms);
