// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! iwl_time_sync_cfg_cmd and the TM/FTM notification layouts, the frame
//! match and the one-peer configuration rules (mvm/time-sync.c).
use super::*;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const PEER: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

/// A received Timing Measurement (WNM-Unprotected action 1) from PEER.
fn timing(token: u8) -> Vec<u8> {
    let mut frame = alloc::vec![0u8; 38];
    frame[0] = 0xd0;
    frame[4..10].copy_from_slice(&OWN);
    frame[10..16].copy_from_slice(&PEER);
    frame[16..22].copy_from_slice(&PEER);
    frame[24] = 11;
    frame[25] = 1;
    frame[26] = token;
    frame
}

fn smoke_iwl_time_sync_layouts() -> TestResult {
    let command = config_command(PEER, PROTOCOLS);
    if command[..4] != [3, 0, 0, 0] || command[4..10] != PEER || command[10..] != [0, 0] {
        return TestResult::Fail("iwl_time_sync_cfg_cmd");
    }
    // ieee80211_is_timing_measurement / ieee80211_is_ftm.
    let mut ftm = alloc::vec![0u8; 44];
    ftm[0] = 0xd0;
    ftm[24] = 4;
    ftm[25] = 33;
    ftm[26] = 9;
    if measurement_token(&timing(7)) != Some(7)
        || measurement_token(&ftm) != Some(9)
        || measurement_token(&timing(7)[..37]).is_some()
        || measurement_token(&ftm[..43]).is_some()
    {
        return TestResult::Fail("TM/FTM frame recognition");
    }
    ftm[25] = 32; // FTM request
    if measurement_token(&ftm).is_some() {
        return TestResult::Fail("FTM request taken for a response");
    }
    // iwl_time_msmt_notify: t2 at 40, t3 at 52 (hi then lo).
    let mut notify = alloc::vec![0u8; 196];
    notify[..6].copy_from_slice(&PEER);
    notify[8] = 7;
    notify[40..44].copy_from_slice(&1u32.to_le_bytes());
    notify[44..48].copy_from_slice(&2u32.to_le_bytes());
    notify[52..56].copy_from_slice(&3u32.to_le_bytes());
    notify[56..60].copy_from_slice(&4u32.to_le_bytes());
    let Some(times) = parse_measurement(&notify) else {
        return TestResult::Fail("iwl_time_msmt_notify refused");
    };
    if times.peer != PEER
        || times.token != 7
        || times.first != (1 << 32) | 2
        || times.second != (3 << 32) | 4
        || parse_measurement(&notify[..195]).is_some()
    {
        return TestResult::Fail("iwl_time_msmt_notify layout");
    }
    // iwl_time_msmt_cfm_notify: t1 at 12, t4 at 24.
    let mut confirm = alloc::vec![0u8; 36];
    confirm[..6].copy_from_slice(&PEER);
    confirm[8] = 5;
    confirm[16..20].copy_from_slice(&10u32.to_le_bytes());
    confirm[28..32].copy_from_slice(&20u32.to_le_bytes());
    let Some(sent) = parse_confirm(&confirm) else {
        return TestResult::Fail("iwl_time_msmt_cfm_notify refused");
    };
    if sent.token != 5
        || sent.first != 10
        || sent.second != 20
        || parse_confirm(&confirm[..35]).is_some()
    {
        return TestResult::Fail("iwl_time_msmt_cfm_notify layout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/time_sync",
    smoke_iwl_time_sync_layouts
);

fn received(frame: Vec<u8>) -> Received {
    Received {
        frame,
        frequency_mhz: 5180,
        signal_dbm: -50,
        link_id: None,
        times: None,
    }
}

#[cfg(feature = "builtin")]
fn smoke_iwl_time_sync_hold_and_config() -> TestResult {
    // iwl_mvm_time_sync_find_skb: frames ahead of the match are dropped.
    let mut held = Held::default();
    held.hold(received(timing(1)));
    held.hold(received(timing(2)));
    held.hold(received(timing(3)));
    let times = Times {
        peer: PEER,
        token: 2,
        first: 100,
        second: 200,
    };
    let Some(released) = held.release(&times) else {
        return TestResult::Fail("matching frame not released");
    };
    if released.frame[26] != 2 || released.times != Some((100, 200)) {
        return TestResult::Fail("released frame / times");
    }
    // Token 1 was dropped; token 3 still waits. Inspect the queue without
    // searching for token 1: Linux's find_skb drains every unmatched frame,
    // so that search would itself discard token 3.
    if held.frames.len() != 1
        || held.frames.front().map(|frame| frame.frame[26]) != Some(3)
        || held.release(&Times { token: 3, ..times }).is_none()
        || !held.is_empty()
    {
        return TestResult::Fail("hold order");
    }
    held.hold(received(timing(1)));
    held.hold(received(timing(3)));
    if held.release(&times).is_some() || !held.is_empty() {
        return TestResult::Fail("unmatched notification did not retire obsolete frames");
    }
    // One peer; another while active is -ENOBUFS; no peer -EOPNOTSUPP.
    let host = Host::default();
    let Ok(config) = host.check(Some(PEER), true) else {
        return TestResult::Fail("first peer refused");
    };
    host.store(config);
    if host.peer() != Some(PEER)
        || host.check(Some(OWN), true) != Err(ENOBUFS)
        || host.check(None, true) != Err(EOPNOTSUPP)
    {
        return TestResult::Fail("one-peer rule");
    }
    // A firmware restart resends the active configuration once.
    host.lost();
    let Some(pending) = host.pending() else {
        return TestResult::Fail("restart lost the configuration");
    };
    host.resent(pending);
    if host.pending().is_some() {
        return TestResult::Fail("resent configuration still pending");
    }
    // Disabling frees the peer.
    let Ok(off) = host.check(Some(PEER), false) else {
        return TestResult::Fail("disable refused");
    };
    host.store(off);
    host.lost();
    if host.peer().is_some() || host.pending().is_some() || host.check(Some(OWN), true).is_err() {
        return TestResult::Fail("disabled configuration");
    }
    TestResult::Pass
}
#[cfg(feature = "builtin")]
kernel_test_in!(
    "drivers/wireless/iwlwifi/time_sync",
    smoke_iwl_time_sync_hold_and_config
);
