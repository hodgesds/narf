// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cfg80211_mlme_register_mgmt's rules, the socket release and type-change
//! purge, nl80211_send_mgmt's layout and the station FRAME checks.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const AP: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
/// mac80211 ieee80211_default_mgmt_stypes[STATION].rx: ACTION, AUTH,
/// PROBE_REQ.
const STATION_RX: u16 = (1 << 13) | (1 << 11) | (1 << 4);

fn entry(name: &str, portid: u32, frame_type: u16, matched: &[u8]) -> Registration {
    Registration {
        name: String::from(name),
        ifindex: 7,
        namespace: 0,
        iftype: 2,
        portid,
        frame_type,
        matched: matched.to_vec(),
    }
}

fn smoke_nl80211_mgmt_register_rules() -> TestResult {
    // A data or control type, stray bits, or an unadvertised subtype.
    for (frame_type, matched) in [
        (0x0008u16, &[][..]),
        (0x01d0, &[]),
        (0x00a0, &[]),  // Disassociation: not in the station RX set.
        (0x00b0, &[3]), // PASN needs the 2-octet algorithm number.
    ] {
        if check_frame_type(STATION_RX, 2, frame_type, matched) != Err(EINVAL) {
            return TestResult::Fail("cfg80211_mlme_register_mgmt type rule");
        }
    }
    if check_frame_type(STATION_RX, 2, 0x00b0, &[7, 0]).is_err()
        || check_frame_type(STATION_RX, 2, 0x00d0, &[]).is_err()
        || check_frame_type(STATION_RX, 2, 0x0040, &[]).is_err()
    {
        return TestResult::Fail("advertised station registration refused");
    }
    // An overlapping prefix of the same type is -EALREADY in either order.
    const NAME: &str = "wlan-mgmt-rules";
    purge(NAME);
    let ok = insert(entry(NAME, 5, 0x00d0, &[0x04, 0x0a])).is_ok()
        && insert(entry(NAME, 6, 0x00d0, &[0x04])) == Err(EALREADY)
        && insert(entry(NAME, 6, 0x00d0, &[0x04, 0x0a, 0x01])) == Err(EALREADY)
        && insert(entry(NAME, 6, 0x00d0, &[0x04, 0x0b])).is_ok()
        && insert(entry(NAME, 6, 0x00b0, &[0x04, 0x0a])).is_ok();
    let listed = registered(NAME);
    purge(NAME);
    if !ok {
        return TestResult::Fail("duplicate registration rule");
    }
    // list_add: the newest registration matches first.
    if listed.len() != 3 || listed[0].0 != 0x00b0 || listed[2].1 != [0x04, 0x0a] {
        return TestResult::Fail("registration order");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/mgmt_rx", smoke_nl80211_mgmt_register_rules);

fn smoke_nl80211_mgmt_release_and_purge() -> TestResult {
    const NAME: &str = "wlan-mgmt-release";
    const OTHER: &str = "wlan-mgmt-release2";
    purge(NAME);
    purge(OTHER);
    let _ = insert(entry(NAME, 5, 0x00d0, &[0x0a]));
    let _ = insert(entry(NAME, 6, 0x00d0, &[0x05]));
    let _ = insert(entry(OTHER, 5, 0x00d0, &[0x0a]));
    // NETLINK_URELEASE of port 5 drops only its own registrations.
    release(0, 5);
    let kept = registered(NAME);
    if kept.len() != 1 || kept[0].2 != 6 || !registered(OTHER).is_empty() {
        purge(NAME);
        return TestResult::Fail("cfg80211_mlme_unregister_socket");
    }
    // Another namespace's port 6 is a different socket.
    release(9, 6);
    let survived = registered(NAME).len() == 1;
    purge(NAME);
    if !survived || !registered(NAME).is_empty() {
        return TestResult::Fail("namespace-scoped release / purge");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/mgmt_rx", smoke_nl80211_mgmt_release_and_purge);

fn find<'a>(attrs: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    attrs.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v)
}

fn smoke_nl80211_mgmt_send_layout() -> TestResult {
    let mut frame = alloc::vec![0u8; 27];
    frame[0] = 0xd0;
    frame[24..27].copy_from_slice(&[0x0a, 0x07, 0x01]);
    let info = RxMgmt {
        frequency_mhz: 5180,
        signal_dbm: -47,
        frame: &frame,
        link_id: Some(1),
        rx_timestamp_ns: 0,
        ack_timestamp_ns: 0,
    };
    let attrs = message(3, 7, &info);
    let Ok(parsed) = attributes(&attrs) else {
        return TestResult::Fail("nl80211_send_mgmt attributes");
    };
    let kinds: Vec<u16> = parsed.iter().map(|(kind, _)| *kind).collect();
    if kinds
        != [
            1,
            3,
            153,
            38,
            ATTR_WIPHY_FREQ_OFFSET,
            151,
            51,
            ATTR_MLO_LINK_ID,
        ]
        || find(&parsed, 38) != Some(&5180u32.to_ne_bytes()[..])
        || find(&parsed, 151) != Some(&(-47i32 as u32).to_ne_bytes()[..])
        || find(&parsed, 153) != Some(&station::wdev_id(3, 7).to_ne_bytes()[..])
        || find(&parsed, 51) != Some(&frame[..])
    {
        return TestResult::Fail("nl80211_send_mgmt order / values");
    }
    // Hardware timestamps are present only when set.
    let timed = RxMgmt {
        signal_dbm: 0,
        link_id: None,
        rx_timestamp_ns: 1_000,
        ack_timestamp_ns: 2_000,
        ..info
    };
    let attrs = message(3, 7, &timed);
    let Ok(parsed) = attributes(&attrs) else {
        return TestResult::Fail("timestamped attributes");
    };
    if find(&parsed, 151).is_some()
        || find(&parsed, ATTR_RX_HW_TIMESTAMP) != Some(&1_000u64.to_ne_bytes()[..])
        || find(&parsed, ATTR_TX_HW_TIMESTAMP) != Some(&2_000u64.to_ne_bytes()[..])
    {
        return TestResult::Fail("RX/TX hardware timestamps");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/mgmt_rx", smoke_nl80211_mgmt_send_layout);

fn action(da: [u8; 6], sa: [u8; 6], bssid: [u8; 6], body: &[u8]) -> Vec<u8> {
    let mut frame = alloc::vec![0u8; 24];
    frame[0] = 0xd0;
    frame[4..10].copy_from_slice(&da);
    frame[10..16].copy_from_slice(&sa);
    frame[16..22].copy_from_slice(&bssid);
    frame.extend_from_slice(body);
    frame
}

fn smoke_nl80211_station_frame_checks() -> TestResult {
    let gas = action([0x02, 9, 9, 9, 9, 9], OWN, [0x02, 9, 9, 9, 9, 9], &[4, 10]);
    let wnm = action(AP, OWN, AP, &[10, 8]);
    // A Public Action frame needs no association; WNM needs one with the AP.
    if station_tx_check(&gas, OWN, None).is_err()
        || station_tx_check(&wnm, OWN, None) != Err(ENOTCONN)
        || station_tx_check(&wnm, OWN, Some(AP)).is_err()
    {
        return TestResult::Fail("cfg80211_mlme_mgmt_tx connection rule");
    }
    let other = [0x02, 1, 2, 3, 4, 5];
    if station_tx_check(&action(other, OWN, AP, &[10, 8]), OWN, Some(AP)) != Err(ENOTCONN)
        || station_tx_check(&action(AP, OWN, other, &[10, 8]), OWN, Some(AP)) != Err(ENOTCONN)
    {
        return TestResult::Fail("DA/BSSID must be the AP");
    }
    let mut htc = wnm.clone();
    htc[1] |= 0x80;
    if station_tx_check(&action(AP, other, AP, &[4, 10]), OWN, Some(AP)) != Err(EINVAL)
        || station_tx_check(&htc, OWN, Some(AP)) != Err(EINVAL)
        || station_tx_check(&wnm[..24], OWN, Some(AP)) != Err(EINVAL)
    {
        return TestResult::Fail("SA / +HTC / length rule");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/mgmt_rx", smoke_nl80211_station_frame_checks);
